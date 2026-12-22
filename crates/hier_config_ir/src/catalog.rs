//! Memory-compact shared collections for templated enterprise fleets.
//!
//! - [`SharedStrSet`] stores a sorted, deduplicated set of interned strings as a
//!   single `Arc<[Arc<str>]>` slice so firewall rules that share identical zone,
//!   application, or object-group lists reuse one allocation even when their rule
//!   names or other selectors differ.
//! - [`CatalogMap`] stores a `BTreeMap`-compatible dictionary of `Arc<V>` values
//!   keyed by `Arc<str>` with transparent copy-on-write cohort sharing
//!   (`Owned` during lowering, `Overlay` against a shared cohort `base` after
//!   fleet interning).

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::collections::btree_map::{self, Entry};
use std::fmt;
use std::iter::Peekable;
use std::marker::PhantomData;
use std::ops::{Deref, Index};
use std::sync::{Arc, LazyLock};

static EMPTY_STR: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from(""));
static EMPTY_STR_SLICE: LazyLock<Arc<[Arc<str>]>> = LazyLock::new(|| Arc::from([]));

/// Intern-friendly immutable UTF-8 string backed by `Arc<str>` (`16 B` inline,
/// `16 B` inside `Option<SharedStr>` via pointer-niche optimization).
///
/// Serializes and deserializes identically to `String`. Empty strings share a
/// single static `Arc<str>` with zero heap allocations.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedStr(Arc<str>);

impl Default for SharedStr {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedStr {
    /// Creates an empty [`SharedStr`] backed by the shared static empty slice.
    pub fn new() -> Self {
        Self(Arc::clone(&EMPTY_STR))
    }

    /// Wraps an already-allocated (or interned) `Arc<str>`, normalizing empty
    /// strings to the shared static empty slice.
    pub fn from_arc(arc: Arc<str>) -> Self {
        if arc.is_empty() {
            Self::new()
        } else {
            Self(arc)
        }
    }

    /// Returns the string contents as a `&str`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns a reference to the underlying `Arc<str>`.
    pub const fn as_arc(&self) -> &Arc<str> {
        &self.0
    }

    /// Returns `true` if `self` and `other` share the same `Arc<str>` allocation.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Deref for SharedStr {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SharedStr {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for SharedStr {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SharedStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.0, f)
    }
}

impl fmt::Display for SharedStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&*self.0, f)
    }
}

impl PartialEq<str> for SharedStr {
    fn eq(&self, other: &str) -> bool {
        &*self.0 == other
    }
}

impl PartialEq<&str> for SharedStr {
    fn eq(&self, other: &&str) -> bool {
        &*self.0 == *other
    }
}

impl PartialEq<String> for SharedStr {
    fn eq(&self, other: &String) -> bool {
        &*self.0 == other.as_str()
    }
}

impl PartialEq<SharedStr> for str {
    fn eq(&self, other: &SharedStr) -> bool {
        self == &*other.0
    }
}

impl PartialEq<SharedStr> for &str {
    fn eq(&self, other: &SharedStr) -> bool {
        *self == &*other.0
    }
}

impl PartialEq<SharedStr> for String {
    fn eq(&self, other: &SharedStr) -> bool {
        self.as_str() == &*other.0
    }
}

impl From<&str> for SharedStr {
    fn from(s: &str) -> Self {
        if s.is_empty() {
            Self::new()
        } else {
            Self(Arc::from(s))
        }
    }
}

impl From<String> for SharedStr {
    fn from(s: String) -> Self {
        if s.is_empty() {
            Self::new()
        } else {
            Self(Arc::from(s))
        }
    }
}

impl From<&String> for SharedStr {
    fn from(s: &String) -> Self {
        Self::from(s.as_str())
    }
}

impl From<Box<str>> for SharedStr {
    fn from(s: Box<str>) -> Self {
        if s.is_empty() {
            Self::new()
        } else {
            Self(Arc::from(s))
        }
    }
}

impl From<Arc<str>> for SharedStr {
    fn from(arc: Arc<str>) -> Self {
        Self::from_arc(arc)
    }
}

impl From<SharedStr> for String {
    fn from(s: SharedStr) -> Self {
        s.0.to_string()
    }
}

impl From<&SharedStr> for String {
    fn from(s: &SharedStr) -> Self {
        s.0.to_string()
    }
}

impl From<SharedStr> for Arc<str> {
    fn from(s: SharedStr) -> Self {
        s.0
    }
}

impl Serialize for SharedStr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SharedStr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SharedStrVisitor;

        impl Visitor<'_> for SharedStrVisitor {
            type Value = SharedStr;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(SharedStr::from(v))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(SharedStr::from(v))
            }
        }

        deserializer.deserialize_str(SharedStrVisitor)
    }
}

/// Sorted, deduplicated string set backed by a shared `Arc<[Arc<str>]>` slice.
///
/// Serializes and deserializes identically to `BTreeSet<String>` (as a sorted
/// JSON array of strings). Empty sets share a single static empty slice with
/// zero heap allocations.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedStrSet(Arc<[Arc<str>]>);

impl Default for SharedStrSet {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SharedStrSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl SharedStrSet {
    /// Creates an empty [`SharedStrSet`] backed by the shared static empty slice.
    pub fn new() -> Self {
        Self(Arc::clone(&EMPTY_STR_SLICE))
    }

    /// Constructs a [`SharedStrSet`] from an already-sorted, deduplicated slice
    /// of interned strings.
    ///
    /// Empty slices are normalized to the shared static empty slice.
    pub fn from_sorted_arcs(items: Arc<[Arc<str>]>) -> Self {
        if items.is_empty() {
            Self::new()
        } else {
            Self(items)
        }
    }

    /// Returns the underlying `Arc<[Arc<str>]>` slice.
    pub const fn as_arc_slice(&self) -> &Arc<[Arc<str>]> {
        &self.0
    }

    /// Returns the backing `&[Arc<str>]` slice.
    pub fn as_arcs(&self) -> &[Arc<str>] {
        &self.0
    }

    /// Returns `true` if `self` and `other` share the exact same backing slice
    /// allocation.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Returns `true` if the set contains no elements.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the number of elements in the set.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the set contains `value`.
    pub fn contains(&self, value: &str) -> bool {
        self.0.binary_search_by(|s| s.as_ref().cmp(value)).is_ok()
    }

    /// Returns an iterator over the elements in sorted order.
    pub fn iter(&self) -> SharedStrSetIter<'_> {
        SharedStrSetIter {
            inner: self.0.iter(),
        }
    }

    /// Inserts `value` into the set, maintaining sorted deduplicated order.
    ///
    /// Returns `true` if `value` was not previously present.
    pub fn insert(&mut self, value: impl Into<String>) -> bool {
        let value = value.into();
        match self.0.binary_search_by(|s| s.as_ref().cmp(value.as_str())) {
            Ok(_) => false,
            Err(idx) => {
                let mut next = Vec::with_capacity(self.0.len() + 1);
                next.extend(self.0[..idx].iter().map(Arc::clone));
                next.push(Arc::from(value));
                next.extend(self.0[idx..].iter().map(Arc::clone));
                self.0 = Arc::from(next);
                true
            }
        }
    }

    /// Extends the set with all strings yielded by `iter`, sorting and
    /// deduplicating in a single rebuild.
    pub fn extend_strings<I>(&mut self, iter: I)
    where
        I: IntoIterator<Item = String>,
    {
        let extra: Vec<String> = iter.into_iter().collect();
        if extra.is_empty() {
            return;
        }
        let mut combined: Vec<Arc<str>> = Vec::with_capacity(self.0.len() + extra.len());
        combined.extend(self.0.iter().map(Arc::clone));
        combined.extend(extra.into_iter().map(Arc::from));
        combined.sort_unstable();
        combined.dedup();
        self.0 = if combined.is_empty() {
            Arc::clone(&EMPTY_STR_SLICE)
        } else {
            Arc::from(combined)
        };
    }
}

impl Extend<String> for SharedStrSet {
    fn extend<T: IntoIterator<Item = String>>(&mut self, iter: T) {
        self.extend_strings(iter);
    }
}

impl FromIterator<String> for SharedStrSet {
    fn from_iter<T: IntoIterator<Item = String>>(iter: T) -> Self {
        let mut items: Vec<Arc<str>> = iter.into_iter().map(Arc::from).collect();
        if items.is_empty() {
            return Self::new();
        }
        items.sort_unstable();
        items.dedup();
        Self(Arc::from(items))
    }
}

impl FromIterator<Arc<str>> for SharedStrSet {
    fn from_iter<T: IntoIterator<Item = Arc<str>>>(iter: T) -> Self {
        let mut items: Vec<Arc<str>> = iter.into_iter().collect();
        if items.is_empty() {
            return Self::new();
        }
        items.sort_unstable();
        items.dedup();
        Self(Arc::from(items))
    }
}

/// Borrowing iterator over the elements of a [`SharedStrSet`].
#[derive(Debug, Clone)]
pub struct SharedStrSetIter<'a> {
    inner: std::slice::Iter<'a, Arc<str>>,
}

impl<'a> Iterator for SharedStrSetIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(AsRef::as_ref)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl DoubleEndedIterator for SharedStrSetIter<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(AsRef::as_ref)
    }
}

impl ExactSizeIterator for SharedStrSetIter<'_> {
    fn len(&self) -> usize {
        self.inner.len()
    }
}

impl std::iter::FusedIterator for SharedStrSetIter<'_> {}

impl<'a> IntoIterator for &'a SharedStrSet {
    type Item = &'a str;
    type IntoIter = SharedStrSetIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl Serialize for SharedStrSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for SharedStrSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SharedStrSetVisitor;

        impl<'de> Visitor<'de> for SharedStrSetVisitor {
            type Value = SharedStrSet;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a sequence of strings")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items: Vec<Arc<str>> = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(value) = seq.next_element::<String>()? {
                    items.push(Arc::from(value));
                }
                if items.is_empty() {
                    return Ok(SharedStrSet::new());
                }
                items.sort_unstable();
                items.dedup();
                Ok(SharedStrSet(Arc::from(items)))
            }
        }

        deserializer.deserialize_seq(SharedStrSetVisitor)
    }
}

enum CatalogMapInner<V> {
    Owned(BTreeMap<Arc<str>, Arc<V>>),
    Overlay {
        base: Arc<BTreeMap<Arc<str>, Arc<V>>>,
        overrides: BTreeMap<Arc<str>, Option<Arc<V>>>,
        len: usize,
    },
}

impl<V> Clone for CatalogMapInner<V> {
    fn clone(&self) -> Self {
        match self {
            Self::Owned(map) => Self::Owned(map.clone()),
            Self::Overlay {
                base,
                overrides,
                len,
            } => Self::Overlay {
                base: Arc::clone(base),
                overrides: overrides.clone(),
                len: *len,
            },
        }
    }
}

/// Serde-transparent, `BTreeMap`-compatible catalog supporting copy-on-write
/// cohort base+overlay sharing with interned `Arc<str>` keys and `Arc<V>` values.
///
/// During per-device lowering, entries live in the `Owned` variant. After fleet
/// interning, devices whose catalog overlaps >= 70% with a cohort base are
/// compressed into an `Overlay` storing only the per-device delta.
pub struct CatalogMap<V>(CatalogMapInner<V>);

impl<V> Clone for CatalogMap<V> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<V> Default for CatalogMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: fmt::Debug> fmt::Debug for CatalogMap<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<V: PartialEq> PartialEq for CatalogMap<V> {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        if let (
            CatalogMapInner::Overlay {
                base: base_a,
                overrides: ov_a,
                ..
            },
            CatalogMapInner::Overlay {
                base: base_b,
                overrides: ov_b,
                ..
            },
        ) = (&self.0, &other.0)
            && Arc::ptr_eq(base_a, base_b)
            && ov_a == ov_b
        {
            return true;
        }
        self.iter()
            .zip(other.iter())
            .all(|((ka, va), (kb, vb))| ka == kb && (Arc::ptr_eq(va, vb) || va == vb))
    }
}

impl<V: Eq> Eq for CatalogMap<V> {}

impl<V> CatalogMap<V> {
    /// Creates an empty owned [`CatalogMap`].
    pub const fn new() -> Self {
        Self(CatalogMapInner::Owned(BTreeMap::new()))
    }

    /// Creates an owned [`CatalogMap`] from an existing `BTreeMap`.
    pub const fn from_owned(map: BTreeMap<Arc<str>, Arc<V>>) -> Self {
        Self(CatalogMapInner::Owned(map))
    }

    /// Creates an overlay [`CatalogMap`] layered on top of a shared cohort
    /// `base` map with per-device `overrides` (`Some(v)` for added/replaced
    /// entries, `None` for entries removed relative to `base`).
    pub fn from_overlay(
        base: Arc<BTreeMap<Arc<str>, Arc<V>>>,
        mut overrides: BTreeMap<Arc<str>, Option<Arc<V>>>,
    ) -> Self {
        let mut len = base.len();
        overrides.retain(|k, ov| match ov {
            Some(_) => {
                if !base.contains_key(k.as_ref()) {
                    len += 1;
                }
                true
            }
            None => {
                if base.contains_key(k.as_ref()) {
                    len -= 1;
                    true
                } else {
                    false
                }
            }
        });
        Self(CatalogMapInner::Overlay {
            base,
            overrides,
            len,
        })
    }

    /// Returns the shared cohort `base` map if this catalog is currently stored
    /// as an overlay, or `None` if it is owned.
    pub const fn base_arc(&self) -> Option<&Arc<BTreeMap<Arc<str>, Arc<V>>>> {
        match &self.0 {
            CatalogMapInner::Owned(_) => None,
            CatalogMapInner::Overlay { base, .. } => Some(base),
        }
    }

    /// Returns the per-device `overrides` map if this catalog is currently stored
    /// as an overlay, or `None` if it is owned.
    pub const fn overrides_map(&self) -> Option<&BTreeMap<Arc<str>, Option<Arc<V>>>> {
        match &self.0 {
            CatalogMapInner::Owned(_) => None,
            CatalogMapInner::Overlay { overrides, .. } => Some(overrides),
        }
    }

    /// Returns `true` if this catalog is backed by a shared cohort overlay.
    pub const fn is_overlay(&self) -> bool {
        matches!(self.0, CatalogMapInner::Overlay { .. })
    }

    /// Returns the number of per-device override entries if this catalog is an
    /// overlay, or `0` if owned.
    pub fn override_count(&self) -> usize {
        match &self.0 {
            CatalogMapInner::Owned(_) => 0,
            CatalogMapInner::Overlay { overrides, .. } => overrides.len(),
        }
    }

    /// Returns the number of logical entries in the catalog.
    pub fn len(&self) -> usize {
        match &self.0 {
            CatalogMapInner::Owned(map) => map.len(),
            CatalogMapInner::Overlay { len, .. } => *len,
        }
    }

    /// Returns `true` if the catalog contains no logical entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a reference to the value corresponding to `key`.
    pub fn get(&self, key: &str) -> Option<&Arc<V>> {
        match &self.0 {
            CatalogMapInner::Owned(map) => map.get(key),
            CatalogMapInner::Overlay {
                base, overrides, ..
            } => match overrides.get(key) {
                Some(entry) => entry.as_ref(),
                None => base.get(key),
            },
        }
    }

    /// Returns `true` if the catalog contains a logical entry for `key`.
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Inserts a key-value pair into the catalog, returning the previous value
    /// if the key was already present.
    ///
    /// When backed by an overlay, updates only the per-device `overrides` map
    /// so the shared cohort `base` remains intact.
    pub fn insert(&mut self, key: impl Into<Arc<str>>, value: impl Into<Arc<V>>) -> Option<Arc<V>> {
        let key = key.into();
        let value = value.into();
        match &mut self.0 {
            CatalogMapInner::Owned(map) => map.insert(key, value),
            CatalogMapInner::Overlay {
                base,
                overrides,
                len,
            } => {
                if overrides.contains_key(key.as_ref()) {
                    let prev = overrides.insert(key, Some(value)).flatten();
                    if prev.is_none() {
                        *len += 1;
                    }
                    prev
                } else {
                    let prev = base.get(key.as_ref()).map(Arc::clone);
                    if prev.is_none() {
                        *len += 1;
                    }
                    overrides.insert(key, Some(value));
                    prev
                }
            }
        }
    }

    /// Inserts an owned value into the catalog wrapped in a fresh [`Arc`],
    /// returning the previous value if the key was already present.
    ///
    /// When backed by an overlay, updates only the per-device `overrides` map
    /// so the shared cohort `base` remains intact.
    pub fn insert_val(&mut self, key: impl Into<Arc<str>>, value: V) -> Option<Arc<V>> {
        self.insert(key, Arc::new(value))
    }

    /// Returns a mutable reference to the value for `key`, inserting `default()`
    /// if absent, using copy-on-write on the individual entry without
    /// materializing a shared cohort `Overlay`.
    pub fn entry_mut_or_insert_with(&mut self, key: &str, default: impl FnOnce() -> V) -> &mut V
    where
        V: Clone,
    {
        match &mut self.0 {
            CatalogMapInner::Owned(map) => Arc::make_mut(
                map.entry(Arc::from(key))
                    .or_insert_with(|| Arc::new(default())),
            ),
            CatalogMapInner::Overlay {
                base,
                overrides,
                len,
            } => match overrides.entry(Arc::from(key)) {
                Entry::Occupied(entry) => {
                    let slot = entry.into_mut();
                    let arc = slot.get_or_insert_with(|| {
                        *len += 1;
                        Arc::new(default())
                    });
                    Arc::make_mut(arc)
                }
                Entry::Vacant(entry) => {
                    let arc = if let Some(base_val) = base.get(key) {
                        Arc::clone(base_val)
                    } else {
                        *len += 1;
                        Arc::new(default())
                    };
                    Arc::make_mut(entry.insert(None).insert(arc))
                }
            },
        }
    }

    /// Shrinks internal allocations on uniquely owned entries (`Arc::get_mut`)
    /// without materializing a shared cohort `Overlay`.
    pub fn shrink_unshared(&mut self, mut shrink_fn: impl FnMut(&mut V)) {
        match &mut self.0 {
            CatalogMapInner::Owned(map) => {
                for arc in map.values_mut() {
                    if let Some(v) = Arc::get_mut(arc) {
                        shrink_fn(v);
                    }
                }
            }
            CatalogMapInner::Overlay { overrides, .. } => {
                for slot in overrides.values_mut() {
                    if let Some(arc) = slot.as_mut()
                        && let Some(v) = Arc::get_mut(arc)
                    {
                        shrink_fn(v);
                    }
                }
            }
        }
    }

    /// Removes all entries from the catalog, resetting it to an empty owned map.
    pub fn clear(&mut self) {
        self.0 = CatalogMapInner::Owned(BTreeMap::new());
    }

    /// Removes `key` from the catalog, returning its previous value if present.
    ///
    /// When backed by an overlay, records a tombstone in `overrides` rather
    /// than cloning the shared cohort `base`.
    pub fn remove(&mut self, key: &str) -> Option<Arc<V>> {
        match &mut self.0 {
            CatalogMapInner::Owned(map) => map.remove(key),
            CatalogMapInner::Overlay {
                base,
                overrides,
                len,
            } => {
                if let Some(existing) = overrides.get_mut(key) {
                    let prev = existing.take();
                    if prev.is_some() {
                        *len -= 1;
                    }
                    if !base.contains_key(key) {
                        overrides.remove(key);
                    }
                    prev
                } else if let Some(base_val) = base.get(key) {
                    *len -= 1;
                    let prev = Some(Arc::clone(base_val));
                    overrides.insert(Arc::from(key), None);
                    prev
                } else {
                    None
                }
            }
        }
    }

    /// Returns a mutable reference to the value corresponding to `key`.
    ///
    /// When backed by an overlay, copies only the target entry's `Arc` handle
    /// into `overrides` so the shared cohort `base` stays intact.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Arc<V>> {
        match &mut self.0 {
            CatalogMapInner::Owned(map) => map.get_mut(key),
            CatalogMapInner::Overlay {
                base, overrides, ..
            } => {
                if overrides.contains_key(key) {
                    overrides.get_mut(key).and_then(Option::as_mut)
                } else if let Some(base_val) = base.get(key) {
                    let key_arc: Arc<str> = Arc::from(key);
                    overrides.insert(Arc::clone(&key_arc), Some(Arc::clone(base_val)));
                    overrides.get_mut(key_arc.as_ref()).and_then(Option::as_mut)
                } else {
                    None
                }
            }
        }
    }

    /// Materializes an overlay into an owned `BTreeMap` if needed and returns
    /// a mutable reference to the underlying map.
    fn make_owned(&mut self) -> &mut BTreeMap<Arc<str>, Arc<V>> {
        if matches!(self.0, CatalogMapInner::Overlay { .. }) {
            let owned = std::mem::take(self).into_owned_map();
            self.0 = CatalogMapInner::Owned(owned);
        }
        match &mut self.0 {
            CatalogMapInner::Owned(map) => map,
            CatalogMapInner::Overlay { .. } => unreachable!("just materialized Owned"),
        }
    }

    /// Consumes this catalog and returns an owned `BTreeMap<Arc<str>, Arc<V>>`.
    pub fn into_owned_map(self) -> BTreeMap<Arc<str>, Arc<V>> {
        match self.0 {
            CatalogMapInner::Owned(map) => map,
            CatalogMapInner::Overlay {
                base, overrides, ..
            } => {
                let mut owned = (*base).clone();
                for (k, ov) in overrides {
                    match ov {
                        Some(v) => {
                            owned.insert(k, v);
                        }
                        None => {
                            owned.remove(k.as_ref());
                        }
                    }
                }
                owned
            }
        }
    }

    /// Gets the given key's corresponding entry in the map for in-place
    /// manipulation, materializing `Owned` via copy-on-write if currently an
    /// overlay.
    pub fn entry(&mut self, key: impl Into<Arc<str>>) -> Entry<'_, Arc<str>, Arc<V>> {
        self.make_owned().entry(key.into())
    }

    /// Retains only the elements specified by the predicate, materializing
    /// `Owned` via copy-on-write if currently an overlay.
    pub fn retain<F>(&mut self, f: F)
    where
        F: FnMut(&Arc<str>, &mut Arc<V>) -> bool,
    {
        self.make_owned().retain(f);
    }

    /// Returns a mutable iterator over all values in sorted key order,
    /// materializing `Owned` via copy-on-write if currently an overlay.
    pub fn values_mut(&mut self) -> btree_map::ValuesMut<'_, Arc<str>, Arc<V>> {
        self.make_owned().values_mut()
    }

    /// Returns an iterator over all logical `(key, value)` pairs in sorted key
    /// order.
    pub fn iter(&self) -> CatalogMapIter<'_, V> {
        match &self.0 {
            CatalogMapInner::Owned(map) => CatalogMapIter(CatalogMapIterInner::Owned(map.iter())),
            CatalogMapInner::Overlay {
                base, overrides, ..
            } => CatalogMapIter(CatalogMapIterInner::Overlay {
                base: base.iter().peekable(),
                overrides: overrides.iter().peekable(),
            }),
        }
    }

    /// Returns an iterator over all logical keys in sorted order.
    pub fn keys(&self) -> CatalogMapKeys<'_, V> {
        CatalogMapKeys(self.iter())
    }

    /// Returns an iterator over all logical values in sorted key order.
    pub fn values(&self) -> CatalogMapValues<'_, V> {
        CatalogMapValues(self.iter())
    }
}

impl<V> Index<&str> for CatalogMap<V> {
    type Output = Arc<V>;

    #[allow(clippy::expect_used)]
    fn index(&self, key: &str) -> &Self::Output {
        self.get(key).expect("no entry found for key")
    }
}

impl<K: Into<Arc<str>>, V> FromIterator<(K, Arc<V>)> for CatalogMap<V> {
    fn from_iter<T: IntoIterator<Item = (K, Arc<V>)>>(iter: T) -> Self {
        let map = iter.into_iter().map(|(k, v)| (k.into(), v)).collect();
        Self::from_owned(map)
    }
}

enum CatalogMapIterInner<'a, V> {
    Owned(btree_map::Iter<'a, Arc<str>, Arc<V>>),
    Overlay {
        base: Peekable<btree_map::Iter<'a, Arc<str>, Arc<V>>>,
        overrides: Peekable<btree_map::Iter<'a, Arc<str>, Option<Arc<V>>>>,
    },
}

/// Borrowing iterator over logical `(&Arc<str>, &Arc<V>)` entries of a
/// [`CatalogMap`] in sorted key order.
pub struct CatalogMapIter<'a, V>(CatalogMapIterInner<'a, V>);

impl<V: fmt::Debug> fmt::Debug for CatalogMapIter<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CatalogMapIter").finish_non_exhaustive()
    }
}

impl<'a, V> Iterator for CatalogMapIter<'a, V> {
    type Item = (&'a Arc<str>, &'a Arc<V>);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            CatalogMapIterInner::Owned(iter) => iter.next(),
            CatalogMapIterInner::Overlay { base, overrides } => loop {
                match (base.peek(), overrides.peek()) {
                    (Some(&(bk, bv)), Some(&(ok, ov))) => match bk.cmp(ok) {
                        Ordering::Less => {
                            base.next();
                            return Some((bk, bv));
                        }
                        Ordering::Equal => {
                            base.next();
                            overrides.next();
                            if let Some(v) = ov {
                                return Some((ok, v));
                            }
                        }
                        Ordering::Greater => {
                            overrides.next();
                            if let Some(v) = ov {
                                return Some((ok, v));
                            }
                        }
                    },
                    (Some(&(bk, bv)), None) => {
                        base.next();
                        return Some((bk, bv));
                    }
                    (None, Some(&(ok, ov))) => {
                        overrides.next();
                        if let Some(v) = ov {
                            return Some((ok, v));
                        }
                    }
                    (None, None) => return None,
                }
            },
        }
    }
}

impl<V> std::iter::FusedIterator for CatalogMapIter<'_, V> {}

/// Borrowing iterator over logical keys of a [`CatalogMap`] in sorted order.
pub struct CatalogMapKeys<'a, V>(CatalogMapIter<'a, V>);

impl<V: fmt::Debug> fmt::Debug for CatalogMapKeys<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CatalogMapKeys").finish_non_exhaustive()
    }
}

impl<'a, V> Iterator for CatalogMapKeys<'a, V> {
    type Item = &'a Arc<str>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, _)| k)
    }
}

impl<V> std::iter::FusedIterator for CatalogMapKeys<'_, V> {}

/// Borrowing iterator over logical values of a [`CatalogMap`] in sorted key
/// order.
pub struct CatalogMapValues<'a, V>(CatalogMapIter<'a, V>);

impl<V: fmt::Debug> fmt::Debug for CatalogMapValues<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CatalogMapValues").finish_non_exhaustive()
    }
}

impl<'a, V> Iterator for CatalogMapValues<'a, V> {
    type Item = &'a Arc<V>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(_, v)| v)
    }
}

impl<V> std::iter::FusedIterator for CatalogMapValues<'_, V> {}

impl<'a, V> IntoIterator for &'a CatalogMap<V> {
    type Item = (&'a Arc<str>, &'a Arc<V>);
    type IntoIter = CatalogMapIter<'a, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<V> IntoIterator for CatalogMap<V> {
    type Item = (Arc<str>, Arc<V>);
    type IntoIter = btree_map::IntoIter<Arc<str>, Arc<V>>;

    fn into_iter(self) -> Self::IntoIter {
        self.into_owned_map().into_iter()
    }
}

impl<V: Serialize> Serialize for CatalogMap<V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.iter().map(|(k, v)| (k.as_ref(), v.as_ref())))
    }
}

impl<'de, V: Deserialize<'de>> Deserialize<'de> for CatalogMap<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CatalogMapVisitor<V>(PhantomData<fn() -> V>);

        impl<'de, V: Deserialize<'de>> Visitor<'de> for CatalogMapVisitor<V> {
            type Value = CatalogMap<V>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map keyed by string")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, V>()? {
                    out.insert(Arc::from(key), Arc::new(value));
                }
                Ok(CatalogMap::from_owned(out))
            }
        }

        deserializer.deserialize_map(CatalogMapVisitor(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn shared_str_set_sorted_dedup_and_serde_matches_btree_set() {
        let mut set = SharedStrSet::new();
        assert!(set.is_empty());
        assert!(set.ptr_eq(&SharedStrSet::default()));

        assert!(set.insert("untrust"));
        assert!(set.insert("dmz"));
        assert!(!set.insert("dmz"));
        assert!(set.insert("trust"));

        assert_eq!(set.len(), 3);
        assert!(set.contains("dmz"));
        assert!(!set.contains("guest"));
        assert_eq!(
            set.iter().collect::<Vec<_>>(),
            vec!["dmz", "trust", "untrust"]
        );

        let btree: BTreeSet<String> = ["dmz", "trust", "untrust"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let json_shared = serde_json::to_string(&set).expect("serialize shared");
        let json_btree = serde_json::to_string(&btree).expect("serialize btree");
        assert_eq!(json_shared, json_btree);

        let back: SharedStrSet = serde_json::from_str(&json_shared).expect("deserialize");
        assert_eq!(back, set);
    }

    fn assert_overlay_serde_and_mutation(
        overlay: &mut CatalogMap<u32>,
        owned: &CatalogMap<u32>,
        base: &Arc<BTreeMap<Arc<str>, Arc<u32>>>,
    ) {
        let json_overlay = serde_json::to_string(overlay).expect("serialize overlay");
        let json_owned = serde_json::to_string(owned).expect("serialize owned");
        assert_eq!(json_overlay, json_owned);

        let back: CatalogMap<u32> = serde_json::from_str(&json_overlay).expect("deserialize");
        assert_eq!(&back, overlay);

        // Mutations on overlay isolate from base and preserve base sharing.
        assert_eq!(overlay.insert("E", Arc::new(5u32)), None);
        assert_eq!(overlay.remove("A"), Some(Arc::new(1u32)));
        assert!(overlay.is_overlay());
        assert!(Arc::ptr_eq(overlay.base_arc().expect("base"), base));
        assert_eq!(base.len(), 3);
        assert_eq!(overlay.len(), 3);
        assert_eq!(
            overlay.keys().map(AsRef::as_ref).collect::<Vec<_>>(),
            vec!["C", "D", "E"]
        );
    }

    #[test]
    fn catalog_map_overlay_equality_iteration_mutation_and_serde() {
        let mut base_map = BTreeMap::new();
        base_map.insert(Arc::from("A"), Arc::new(1u32));
        base_map.insert(Arc::from("B"), Arc::new(2u32));
        base_map.insert(Arc::from("C"), Arc::new(3u32));
        let base = Arc::new(base_map);

        let mut overrides = BTreeMap::new();
        overrides.insert(Arc::from("B"), None);
        overrides.insert(Arc::from("C"), Some(Arc::new(30u32)));
        overrides.insert(Arc::from("D"), Some(Arc::new(4u32)));

        let mut overlay = CatalogMap::from_overlay(Arc::clone(&base), overrides);
        assert!(overlay.is_overlay());
        assert_eq!(overlay.len(), 3);
        assert_eq!(overlay.get("A").map(|v| **v), Some(1));
        assert_eq!(overlay.get("B"), None);
        assert_eq!(overlay["C"], Arc::new(30));
        assert_eq!(overlay["D"], Arc::new(4));

        let mut owned = CatalogMap::new();
        owned.insert("A", Arc::new(1u32));
        owned.insert("C", Arc::new(30u32));
        owned.insert("D", Arc::new(4u32));
        assert_eq!(overlay, owned);

        let keys: Vec<&str> = overlay.keys().map(AsRef::as_ref).collect();
        assert_eq!(keys, vec!["A", "C", "D"]);

        assert_overlay_serde_and_mutation(&mut overlay, &owned, &base);
    }

    #[test]
    fn catalog_map_entry_mut_on_base_and_tombstone_preserves_overlay() {
        let mut base_map = BTreeMap::new();
        base_map.insert(Arc::from("A"), Arc::new(vec![1u32]));
        base_map.insert(Arc::from("B"), Arc::new(vec![2u32]));
        let base = Arc::new(base_map);

        let mut overrides = BTreeMap::new();
        overrides.insert(Arc::from("B"), None);
        let mut overlay = CatalogMap::from_overlay(Arc::clone(&base), overrides);
        assert!(overlay.is_overlay());
        assert_eq!(overlay.len(), 1);

        // Mutating an existing base entry copies only that entry into overrides.
        overlay.entry_mut_or_insert_with("A", Vec::new).push(10);
        assert!(overlay.is_overlay());
        assert!(Arc::ptr_eq(overlay.base_arc().expect("base"), &base));
        assert_eq!(overlay["A"].as_slice(), &[1, 10]);
        assert_eq!(base["A"].as_slice(), &[1]);

        // Re-inserting over a tombstone increments len without leaving overlay mode.
        overlay.entry_mut_or_insert_with("B", || vec![20]).push(21);
        assert!(overlay.is_overlay());
        assert_eq!(overlay.len(), 2);
        assert_eq!(overlay["B"].as_slice(), &[20, 21]);
        assert_eq!(base["B"].as_slice(), &[2]);
    }

    #[test]
    fn catalog_map_insert_val_and_new_entry_preserve_overlay() {
        let mut base_map = BTreeMap::new();
        base_map.insert(Arc::from("A"), Arc::new(vec![1u32]));
        let base = Arc::new(base_map);
        let mut overlay = CatalogMap::from_overlay(Arc::clone(&base), BTreeMap::new());

        overlay.entry_mut_or_insert_with("C", || vec![30]);
        assert_eq!(overlay.insert_val("D", vec![40]), None);
        assert!(overlay.is_overlay());
        assert!(Arc::ptr_eq(overlay.base_arc().expect("base"), &base));
        assert_eq!(overlay.len(), 3);
        assert_eq!(overlay["C"].as_slice(), &[30]);
        assert_eq!(overlay["D"].as_slice(), &[40]);
        assert_eq!(base.len(), 1);
    }

    #[test]
    fn catalog_map_shrink_unshared_preserves_overlay_and_shrinks_local_entries() {
        let mut shared_vec = Vec::with_capacity(64);
        shared_vec.push(1u32);
        let shared_arc = Arc::new(shared_vec);
        let mut base_map = BTreeMap::new();
        base_map.insert(Arc::from("SHARED"), Arc::clone(&shared_arc));
        let base = Arc::new(base_map);

        let mut local_vec = Vec::with_capacity(64);
        local_vec.push(2u32);
        let mut overrides = BTreeMap::new();
        overrides.insert(Arc::from("LOCAL"), Some(Arc::new(local_vec)));

        let mut overlay = CatalogMap::from_overlay(Arc::clone(&base), overrides);
        assert!(overlay.is_overlay());
        assert!(overlay["LOCAL"].capacity() >= 64);

        overlay.shrink_unshared(Vec::shrink_to_fit);

        // Must remain an overlay referencing the exact same cohort base!
        assert!(overlay.is_overlay());
        assert!(Arc::ptr_eq(overlay.base_arc().expect("base"), &base));
        // Unshared local override was shrunk; shared base entry was untouched.
        assert_eq!(overlay["LOCAL"].capacity(), 1);
        assert!(shared_arc.capacity() >= 64);
    }
}
