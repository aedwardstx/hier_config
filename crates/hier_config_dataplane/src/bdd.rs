//! Arena-backed Reduced Ordered Binary Decision Diagram (ROBDD) engine with
//! complement edges, packed 12-byte nodes, flat SIMD-probed `SwissTable` unique
//! table, bounded direct-mapped apply caches, and mark-and-sweep garbage
//! collection.
//!
//! Every boolean operation maintains the canonical Brace–Rudell–Bryant (1990)
//! complement-edge ROBDD invariants:
//!
//! 1. **Ordering**: every child of a node with variable `v` is either a terminal or has
//!    variable `v' > v`.
//! 2. **Reduction**: no node has `low == high`, and no two live nodes share `(var, low, high)`.
//! 3. **Complement Canonicalization**: bit 0 of [`BddId`] is the negation flag; every stored
//!    node's `high` edge is uncomplemented (`!high.is_complemented()`).
//!
//! Consequently, negation (`not`) is `O(1)` (`id ^ 1`) with zero allocation, `or`/`diff`/
//! `implies` reuse `and` via De Morgan's laws, and semantically equivalent boolean functions
//! always share the exact same [`BddId`] (`a == b` in `O(1)`).

use std::error::Error;
use std::fmt;

use rustc_hash::FxHashMap;

const INITIAL_BUCKET_CAP: usize = 256;
const INITIAL_APPLY_CAP: usize = 1 << 10;
const MAX_APPLY_CAP: usize = 1 << 19; // 524,288 entries (~6 MiB hard cap)
const EMPTY_SLOT: u32 = u32::MAX;
const CTRL_EMPTY_WORD: u64 = 0x8080_8080_8080_8080;

/// Variable index in a [`BddArena`]. Smaller indices appear closer to the root.
pub type BddVar = u16;

/// Default maximum number of live non-terminal BDD nodes allowed in a [`BddArena`].
pub const DEFAULT_MAX_BDD_NODES: usize = 1_000_000;

/// Compact 32-bit handle identifying a node (or terminal) in a [`BddArena`].
///
/// Bit 0 is the complement (negation) bit; bits `1..32` store the arena slot index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BddId(u32);

impl BddId {
    /// Terminal node representing boolean `false` (empty set).
    pub const FALSE: Self = Self(0);
    /// Terminal node representing boolean `true` (universal set).
    pub const TRUE: Self = Self(1);

    /// Returns `true` if this handle is the `FALSE` terminal.
    #[inline]
    pub const fn is_false(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if this handle is the `TRUE` terminal.
    #[inline]
    pub const fn is_true(self) -> bool {
        self.0 == 1
    }

    /// Returns `true` if this handle is either `FALSE` or `TRUE`.
    #[inline]
    pub const fn is_terminal(self) -> bool {
        self.0 < 2
    }

    /// Returns `true` if the complement (negation) bit is set.
    #[inline]
    pub const fn is_complemented(self) -> bool {
        (self.0 & 1) != 0
    }

    /// Returns the logical negation `!self` in `O(1)` (zero allocation).
    #[inline]
    #[must_use]
    pub const fn negate(self) -> Self {
        Self(self.0 ^ 1)
    }

    /// Returns the underlying uncomplemented arena slot index.
    #[inline]
    pub const fn index(self) -> usize {
        (self.0 >> 1) as usize
    }

    #[inline]
    const fn from_slot(slot: u32) -> Self {
        Self(slot << 1)
    }

    #[inline]
    const fn slot(self) -> u32 {
        self.0 >> 1
    }
}

/// Error returned when a BDD operation would exceed the arena's configured node budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BddLimitError {
    /// Configured maximum number of live non-terminal decision nodes.
    pub limit: usize,
    /// Number of non-terminal decision nodes that the operation attempted to reach.
    pub attempted: usize,
}

impl fmt::Display for BddLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BDD node limit exceeded: attempted to allocate node {} (limit {})",
            self.attempted, self.limit
        )
    }
}

impl Error for BddLimitError {}

/// Packed 12-byte ROBDD decision node.
#[derive(Debug, Clone, Copy)]
struct BddNode {
    var: BddVar,
    mark_gen: u16,
    low: BddId,
    high: BddId,
}

const _: () = assert!(size_of::<BddNode>() == 12);

#[derive(Debug, Clone, Copy)]
struct BinaryCacheEntry {
    a: BddId,
    b: BddId,
    res: BddId,
}

impl BinaryCacheEntry {
    const EMPTY: Self = Self {
        a: BddId(u32::MAX),
        b: BddId(u32::MAX),
        res: BddId::FALSE,
    };
}

#[derive(Debug, Clone, Copy)]
struct IteCacheEntry {
    cond: BddId,
    then_id: BddId,
    else_id: BddId,
    res: BddId,
}

impl IteCacheEntry {
    const EMPTY: Self = Self {
        cond: BddId(u32::MAX),
        then_id: BddId(u32::MAX),
        else_id: BddId(u32::MAX),
        res: BddId::FALSE,
    };
}

/// Arena-allocated Complement-Edge Reduced Ordered Binary Decision Diagram manager
/// with SIMD-probed `SwissTable` hash-consing, bounded lossy apply caches, and mark-and-sweep GC.
#[derive(Debug, Clone)]
pub struct BddArena {
    nodes: Vec<BddNode>,
    ctrl: Vec<u64>,
    slots: Vec<u32>,
    free_slots: Vec<u32>,
    live_nodes: usize,
    gc_gen: u16,
    and_cache: Vec<BinaryCacheEntry>,
    xor_cache: Vec<BinaryCacheEntry>,
    ite_cache: Vec<IteCacheEntry>,
    max_nodes: usize,
}

impl Default for BddArena {
    fn default() -> Self {
        Self::new()
    }
}

impl BddArena {
    /// Terminal handle for boolean `false`.
    pub const FALSE: BddId = BddId::FALSE;
    /// Terminal handle for boolean `true`.
    pub const TRUE: BddId = BddId::TRUE;

    /// Creates a new arena with the default node limit ([`DEFAULT_MAX_BDD_NODES`]).
    pub fn new() -> Self {
        Self::with_max_nodes(DEFAULT_MAX_BDD_NODES)
    }

    /// Creates a new arena allowing at most `max_nodes` live non-terminal decision nodes.
    pub fn with_max_nodes(max_nodes: usize) -> Self {
        let sentinel = BddNode {
            var: BddVar::MAX,
            mark_gen: 0,
            low: BddId::FALSE,
            high: BddId::FALSE,
        };
        let node_cap = max_nodes.min(INITIAL_BUCKET_CAP);
        let mut nodes = Vec::with_capacity(node_cap.saturating_add(1));
        nodes.push(sentinel);
        let table_cap = (node_cap.next_power_of_two()).max(64);
        let apply_cap = INITIAL_APPLY_CAP.min(max_nodes.next_power_of_two().max(64));
        Self {
            nodes,
            ctrl: vec![CTRL_EMPTY_WORD; table_cap >> 3],
            slots: vec![EMPTY_SLOT; table_cap],
            free_slots: Vec::new(),
            live_nodes: 0,
            gc_gen: 1,
            and_cache: vec![BinaryCacheEntry::EMPTY; apply_cap],
            xor_cache: Vec::new(),
            ite_cache: Vec::new(),
            max_nodes,
        }
    }

    /// Returns the number of live non-terminal decision nodes.
    pub const fn node_count(&self) -> usize {
        self.live_nodes
    }

    /// Returns the total number of allocated node slots (including the terminal sentinel
    /// at index `0` and any currently freed slots).
    pub const fn allocated_slots(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the configured maximum number of live non-terminal decision nodes.
    pub const fn max_nodes(&self) -> usize {
        self.max_nodes
    }

    /// Updates the maximum number of live non-terminal decision nodes allowed.
    pub const fn set_max_nodes(&mut self, max_nodes: usize) {
        self.max_nodes = max_nodes;
    }

    /// Clears the direct-mapped `and`, `xor`, and `ite` apply caches without reclaiming nodes.
    pub fn clear_apply_caches(&mut self) {
        self.and_cache.fill(BinaryCacheEntry::EMPTY);
        if !self.xor_cache.is_empty() {
            self.xor_cache.fill(BinaryCacheEntry::EMPTY);
        }
        if !self.ite_cache.is_empty() {
            self.ite_cache.fill(IteCacheEntry::EMPTY);
        }
    }

    /// Reclaims all non-terminal nodes unreachable from `roots` via iterative
    /// mark-and-sweep garbage collection, returning the number of freed nodes.
    ///
    /// Live `BddId` handles in `roots` (and all nodes reachable from them) remain
    /// valid with unchanged indices.
    pub fn collect_garbage(&mut self, roots: &[BddId]) -> usize {
        self.collect_garbage_since(1, roots)
    }

    /// Reclaims unreachable non-terminal nodes allocated at slot index `>= pinned_prefix`
    /// while preserving all live nodes at slot index `< pinned_prefix` (and everything
    /// reachable from either them or `roots`).
    ///
    /// This allows scoped algorithms (such as multi-origin symbolic reachability) to
    /// sweep their own dead intermediate nodes without invalidating any `BddId` handles
    /// created by the caller prior to `pinned_prefix = arena.allocated_slots()`.
    pub fn collect_garbage_since(&mut self, pinned_prefix: usize, roots: &[BddId]) -> usize {
        if self.live_nodes == 0 {
            return 0;
        }
        let epoch = self.advance_gc_epoch();
        self.mark_reachable_slots(pinned_prefix, roots, epoch);

        self.ctrl.fill(CTRL_EMPTY_WORD);
        self.slots.fill(EMPTY_SLOT);
        self.clear_apply_caches();

        let prev_live = self.live_nodes;
        let mut new_live = 0usize;
        self.free_slots.clear();

        for idx in 1..self.nodes.len() {
            #[allow(clippy::cast_possible_truncation)]
            let slot = idx as u32;
            let node = self.nodes[idx];
            if node.mark_gen == epoch {
                let hash = hash_node(node.var, node.low, node.high);
                Self::insert_unique_slot(&mut self.ctrl, &mut self.slots, hash, slot);
                new_live += 1;
            } else {
                self.nodes[idx].mark_gen = 0;
                self.free_slots.push(slot);
            }
        }

        self.live_nodes = new_live;
        prev_live.saturating_sub(new_live)
    }

    fn advance_gc_epoch(&mut self) -> u16 {
        self.gc_gen = self.gc_gen.wrapping_add(1);
        if self.gc_gen == 0 {
            for node in &mut self.nodes {
                node.mark_gen = 0;
            }
            self.gc_gen = 1;
        }
        self.gc_gen
    }

    #[inline]
    fn for_each_occupied_slot(ctrl: &[u64], slots: &[u32], mut f: impl FnMut(u32)) {
        let (pairs, rem) = ctrl.as_chunks::<2>();
        debug_assert!(rem.is_empty(), "BddArena ctrl word count must be even");
        for (pair_idx, &[w0, w1]) in pairs.iter().enumerate() {
            let mut group = [0u8; 16];
            group[..8].copy_from_slice(&w0.to_le_bytes());
            group[8..].copy_from_slice(&w1.to_le_bytes());
            let mut occ = !hier_config_simd::probe_empty_group16_simd(&group);
            let base = pair_idx << 4;
            while occ != 0 {
                let offset = occ.trailing_zeros() as usize;
                occ &= occ - 1;
                f(slots[base + offset]);
            }
        }
    }

    fn mark_reachable_slots(&mut self, pinned_prefix: usize, roots: &[BddId], epoch: u16) {
        let mut stack: Vec<u32> = Vec::with_capacity(roots.len().saturating_mul(2));
        if pinned_prefix > 1 {
            Self::for_each_occupied_slot(&self.ctrl, &self.slots, |slot| {
                if (slot as usize) < pinned_prefix {
                    stack.push(slot);
                }
            });
        }
        for &root in roots {
            if !root.is_terminal() {
                stack.push(root.slot());
            }
        }
        while let Some(slot) = stack.pop() {
            let Some(node) = self.nodes.get_mut(slot as usize) else {
                continue;
            };
            if node.mark_gen == epoch {
                continue;
            }
            node.mark_gen = epoch;
            let (lo, hi) = (node.low, node.high);
            if !lo.is_terminal() {
                stack.push(lo.slot());
            }
            if !hi.is_terminal() {
                stack.push(hi.slot());
            }
        }
    }

    /// Walks a contiguous MSB-first range of variables `start_var..start_var + width`
    /// starting at `id` and extracts the longest leading prefix of variables whose values
    /// are uniquely fixed across every satisfying assignment of `id`.
    ///
    /// Returns `Some((bits, fixed_len))` where the top `fixed_len` bits of `bits`
    /// (MSB-aligned in `u32`) hold the forced values and the remaining bits are zero.
    /// Returns `None` if `id` is [`BddId::FALSE`].
    pub fn fixed_leading_bits_u32(
        &self,
        id: BddId,
        start_var: BddVar,
        width: u8,
    ) -> Option<(u32, u8)> {
        if id.is_false() {
            return None;
        }
        let max_bits = width.min(32);
        let mut curr = id;
        let mut bits = 0u32;
        let mut len = 0u8;
        for bit in 0..max_bits {
            let Some((var, low, high)) = self.node(curr) else {
                break;
            };
            let expected = start_var.saturating_add(u16::from(bit));
            if var != expected {
                break;
            }
            if low.is_false() {
                bits |= 1u32 << (31 - bit);
                curr = high;
                len += 1;
            } else if high.is_false() {
                curr = low;
                len += 1;
            } else {
                break;
            }
        }
        Some((bits, len))
    }

    /// Walks a contiguous MSB-first range of variables `start_var..start_var + width`
    /// starting at `id` and extracts the longest leading prefix of variables whose values
    /// are uniquely fixed across every satisfying assignment of `id`.
    ///
    /// Returns `Some((bits, fixed_len))` where the top `fixed_len` bits of `bits`
    /// (MSB-aligned in `u128`) hold the forced values and the remaining bits are zero.
    /// Returns `None` if `id` is [`BddId::FALSE`].
    pub fn fixed_leading_bits_u128(
        &self,
        id: BddId,
        start_var: BddVar,
        width: u8,
    ) -> Option<(u128, u8)> {
        if id.is_false() {
            return None;
        }
        let max_bits = width.min(128);
        let mut curr = id;
        let mut bits = 0u128;
        let mut len = 0u8;
        for bit in 0..max_bits {
            let Some((var, low, high)) = self.node(curr) else {
                break;
            };
            let expected = start_var.saturating_add(u16::from(bit));
            if var != expected {
                break;
            }
            if low.is_false() {
                bits |= 1u128 << (127 - bit);
                curr = high;
                len += 1;
            } else if high.is_false() {
                curr = low;
                len += 1;
            } else {
                break;
            }
        }
        Some((bits, len))
    }

    /// Returns `(var, low, high)` for a non-terminal node (with complement edge
    /// applied to `low` and `high`), or `None` for terminals.
    pub fn node(&self, id: BddId) -> Option<(BddVar, BddId, BddId)> {
        if id.is_terminal() {
            return None;
        }
        self.nodes.get(id.index()).map(|n| {
            if id.is_complemented() {
                (n.var, n.low.negate(), n.high.negate())
            } else {
                (n.var, n.low, n.high)
            }
        })
    }

    /// Returns `true` if `id` is satisfiable (not equal to [`BddId::FALSE`]).
    pub const fn is_sat(&self, id: BddId) -> bool {
        !id.is_false()
    }

    /// Returns `true` if `id` is a tautology (equal to [`BddId::TRUE`]).
    pub const fn is_tautology(&self, id: BddId) -> bool {
        id.is_true()
    }

    /// Returns a BDD representing the positive literal `var == true`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating the node would exceed `max_nodes`.
    pub fn var(&mut self, var: BddVar) -> Result<BddId, BddLimitError> {
        self.mk(var, BddId::FALSE, BddId::TRUE)
    }

    /// Returns a BDD representing the literal `var == value`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating the node would exceed `max_nodes`.
    pub fn literal(&mut self, var: BddVar, value: bool) -> Result<BddId, BddLimitError> {
        if value {
            self.mk(var, BddId::FALSE, BddId::TRUE)
        } else {
            self.mk(var, BddId::TRUE, BddId::FALSE)
        }
    }

    /// Returns the logical negation `!id` in `O(1)` without allocating any nodes.
    ///
    /// # Errors
    /// Never fails with complement edges (signature preserved for API compatibility).
    pub const fn not(&mut self, id: BddId) -> Result<BddId, BddLimitError> {
        Ok(id.negate())
    }

    /// Returns the logical conjunction `a && b`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn and(&mut self, a: BddId, b: BddId) -> Result<BddId, BddLimitError> {
        if a.0 == 0 || b.0 == 0 || (a.0 ^ b.0) == 1 {
            return Ok(BddId::FALSE);
        }
        if a.0 == 1 {
            return Ok(b);
        }
        if b.0 == 1 || a.0 == b.0 {
            return Ok(a);
        }
        let (ka, kb) = if a.0 <= b.0 { (a, b) } else { (b, a) };
        let h = hash_pair(ka, kb);
        let slot = h & (self.and_cache.len() - 1);
        let entry = self.and_cache[slot];
        if entry.a == ka && entry.b == kb {
            return Ok(entry.res);
        }
        let na = self.nodes[(a.0 >> 1) as usize];
        let nb = self.nodes[(b.0 >> 1) as usize];
        let (top, a_lo, a_hi, b_lo, b_hi) = match na.var.cmp(&nb.var) {
            std::cmp::Ordering::Less => {
                let (al, ah) = if (a.0 & 1) != 0 {
                    (BddId(na.low.0 ^ 1), BddId(na.high.0 ^ 1))
                } else {
                    (na.low, na.high)
                };
                (na.var, al, ah, b, b)
            }
            std::cmp::Ordering::Greater => {
                let (bl, bh) = if (b.0 & 1) != 0 {
                    (BddId(nb.low.0 ^ 1), BddId(nb.high.0 ^ 1))
                } else {
                    (nb.low, nb.high)
                };
                (nb.var, a, a, bl, bh)
            }
            std::cmp::Ordering::Equal => {
                let (al, ah) = if (a.0 & 1) != 0 {
                    (BddId(na.low.0 ^ 1), BddId(na.high.0 ^ 1))
                } else {
                    (na.low, na.high)
                };
                let (bl, bh) = if (b.0 & 1) != 0 {
                    (BddId(nb.low.0 ^ 1), BddId(nb.high.0 ^ 1))
                } else {
                    (nb.low, nb.high)
                };
                (na.var, al, ah, bl, bh)
            }
        };
        let low = if a_lo.0 == 0 || b_lo.0 == 0 || (a_lo.0 ^ b_lo.0) == 1 {
            BddId::FALSE
        } else if a_lo.0 == 1 {
            b_lo
        } else if b_lo.0 == 1 || a_lo.0 == b_lo.0 {
            a_lo
        } else {
            self.and(a_lo, b_lo)?
        };
        let high = if a_hi.0 == 0 || b_hi.0 == 0 || (a_hi.0 ^ b_hi.0) == 1 {
            BddId::FALSE
        } else if a_hi.0 == 1 {
            b_hi
        } else if b_hi.0 == 1 || a_hi.0 == b_hi.0 {
            a_hi
        } else {
            self.and(a_hi, b_hi)?
        };
        let res = self.mk(top, low, high)?;
        let write_slot = h & (self.and_cache.len() - 1);
        self.and_cache[write_slot] = BinaryCacheEntry { a: ka, b: kb, res };
        Ok(res)
    }

    /// Returns the logical disjunction `a || b` via De Morgan's law `!(!a && !b)`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn or(&mut self, a: BddId, b: BddId) -> Result<BddId, BddLimitError> {
        Ok(self.and(a.negate(), b.negate())?.negate())
    }

    /// Returns the logical exclusive-or `a ^ b`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn xor(&mut self, a: BddId, b: BddId) -> Result<BddId, BddLimitError> {
        if a.is_false() {
            return Ok(b);
        }
        if b.is_false() {
            return Ok(a);
        }
        if a.is_true() {
            return Ok(b.negate());
        }
        if b.is_true() {
            return Ok(a.negate());
        }
        if a == b {
            return Ok(BddId::FALSE);
        }
        if a == b.negate() {
            return Ok(BddId::TRUE);
        }
        if self.xor_cache.is_empty() {
            self.xor_cache = vec![BinaryCacheEntry::EMPTY; self.and_cache.len()];
        }
        // Normalize complement bits: (!a) ^ b == !(a ^ b), (!a) ^ (!b) == a ^ b.
        let flip = a.is_complemented() ^ b.is_complemented();
        let ua = BddId(a.0 & !1);
        let ub = BddId(b.0 & !1);
        let (ka, kb) = ordered_pair(ua, ub);
        let slot = hash_pair(ka, kb) & (self.xor_cache.len() - 1);
        let entry = self.xor_cache[slot];
        if entry.a == ka && entry.b == kb {
            return Ok(if flip { entry.res.negate() } else { entry.res });
        }
        let top = self.top_var_two(ua, ub);
        let (a_lo, a_hi) = self.split(ua, top);
        let (b_lo, b_hi) = self.split(ub, top);
        let low = self.xor(a_lo, b_lo)?;
        let high = self.xor(a_hi, b_hi)?;
        let res = self.mk(top, low, high)?;
        let write_slot = hash_pair(ka, kb) & (self.xor_cache.len() - 1);
        self.xor_cache[write_slot] = BinaryCacheEntry { a: ka, b: kb, res };
        Ok(if flip { res.negate() } else { res })
    }

    /// Returns the logical implication `a -> b` (`!a || b`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn implies(&mut self, a: BddId, b: BddId) -> Result<BddId, BddLimitError> {
        self.or(a.negate(), b)
    }

    /// Returns the set difference `a && !b`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn diff(&mut self, a: BddId, b: BddId) -> Result<BddId, BddLimitError> {
        self.and(a, b.negate())
    }

    /// Returns the if-then-else operation `(cond && then_id) || (!cond && else_id)`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn ite(
        &mut self,
        cond: BddId,
        then_id: BddId,
        else_id: BddId,
    ) -> Result<BddId, BddLimitError> {
        if let Some(fast) = self.ite_fast_path(cond, then_id, else_id)? {
            return Ok(fast);
        }
        if self.ite_cache.is_empty() {
            self.ite_cache = vec![IteCacheEntry::EMPTY; self.and_cache.len()];
        }
        let slot = hash_triple(cond, then_id, else_id) & (self.ite_cache.len() - 1);
        let entry = self.ite_cache[slot];
        if entry.cond == cond && entry.then_id == then_id && entry.else_id == else_id {
            return Ok(entry.res);
        }
        let top = self.top_var_three(cond, then_id, else_id);
        let (c_lo, c_hi) = self.split(cond, top);
        let (t_lo, t_hi) = self.split(then_id, top);
        let (e_lo, e_hi) = self.split(else_id, top);
        let low = self.ite(c_lo, t_lo, e_lo)?;
        let high = self.ite(c_hi, t_hi, e_hi)?;
        let res = self.mk(top, low, high)?;
        let write_slot = hash_triple(cond, then_id, else_id) & (self.ite_cache.len() - 1);
        self.ite_cache[write_slot] = IteCacheEntry {
            cond,
            then_id,
            else_id,
            res,
        };
        Ok(res)
    }

    /// Cofactors `id` by fixing `var` to `value`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn restrict(
        &mut self,
        id: BddId,
        var: BddVar,
        value: bool,
    ) -> Result<BddId, BddLimitError> {
        if id.is_terminal() || self.nodes[id.index()].var > var {
            return Ok(id);
        }
        let mut cache = FxHashMap::default();
        self.restrict_inner(id, var, value, &mut cache)
    }

    /// Existentially quantifies a single variable `var` out of `id`: `id[var=0] || id[var=1]`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn exists_var(&mut self, id: BddId, var: BddVar) -> Result<BddId, BddLimitError> {
        self.exists_range(id, var, var.saturating_add(1))
    }

    /// Existentially quantifies all variables in the contiguous half-open range
    /// `start_var..end_var` out of `id` without allocating or sorting a variable slice.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub(crate) fn exists_range(
        &mut self,
        id: BddId,
        start_var: BddVar,
        end_var: BddVar,
    ) -> Result<BddId, BddLimitError> {
        if id.is_terminal() || start_var >= end_var || self.nodes[id.index()].var >= end_var {
            return Ok(id);
        }
        let mut cache = FxHashMap::default();
        self.exists_range_inner(id, start_var, end_var, &mut cache)
    }

    /// Existentially quantifies all variables in `vars` out of `id`.
    ///
    /// Duplicates and ordering in `vars` are normalized automatically.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn exists(&mut self, id: BddId, vars: &[BddVar]) -> Result<BddId, BddLimitError> {
        if id.is_terminal() || vars.is_empty() {
            return Ok(id);
        }
        if is_contiguous_ascending(vars) {
            return self.exists_range(id, vars[0], vars[vars.len() - 1].saturating_add(1));
        }
        let mut sorted = vars.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut cache = FxHashMap::default();
        self.exists_sorted(id, &sorted, &mut cache)
    }

    /// Universally quantifies all variables in `vars` out of `id`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn forall(&mut self, id: BddId, vars: &[BddVar]) -> Result<BddId, BddLimitError> {
        let ex = self.exists(id.negate(), vars)?;
        Ok(ex.negate())
    }

    /// Extracts one deterministic satisfying partial assignment for `id`.
    ///
    /// Returns `None` if `id` is [`BddId::FALSE`]. For [`BddId::TRUE`], returns `Some(vec![])`.
    /// Variables not appearing in the returned vector are unconstrained ("don't care").
    pub fn sat_one(&self, id: BddId) -> Option<Vec<(BddVar, bool)>> {
        if id.is_false() {
            return None;
        }
        let mut assignment = Vec::new();
        let mut curr = id;
        while !curr.is_terminal() {
            let (var, low, high) = self.node(curr)?;
            if low.is_false() {
                assignment.push((var, true));
                curr = high;
            } else {
                assignment.push((var, false));
                curr = low;
            }
        }
        Some(assignment)
    }

    /// Returns `true` if `id` is satisfiable and uniquely fixes all `total_vars`
    /// variables `0..total_vars` to a single concrete assignment (singleton minterm) (#7511).
    #[must_use]
    pub fn is_singleton(&self, id: BddId, total_vars: u16) -> bool {
        if id.is_false() {
            return false;
        }
        let mut curr = id;
        let mut fixed = 0u16;
        while let Some((var, low, high)) = self.node(curr) {
            if var >= total_vars {
                return false;
            }
            if low.is_false() && !high.is_false() {
                fixed += 1;
                curr = high;
            } else if high.is_false() && !low.is_false() {
                fixed += 1;
                curr = low;
            } else {
                return false;
            }
        }
        curr.is_true() && fixed == total_vars
    }

    /// Applies an ordered list of preference constraints to `bdd`, keeping each
    /// preference whose conjunction with the current set is satisfiable, and
    /// short-circuiting early as soon as `bdd` is narrowed to a single concrete
    /// assignment over `total_vars` variables (or is unsatisfiable) (#7511).
    ///
    /// Returns `(refined_bdd, preferences_evaluated)`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn apply_ordered_preferences(
        &mut self,
        bdd: BddId,
        preferences: &[BddId],
        total_vars: u16,
    ) -> Result<(BddId, usize), BddLimitError> {
        if bdd.is_false() {
            return Ok((BddId::FALSE, 0));
        }
        let mut current = bdd;
        let mut evaluated = 0usize;
        for &pref in preferences {
            if total_vars > 0 && self.is_singleton(current, total_vars) {
                break;
            }
            evaluated += 1;
            if pref.is_true() || pref.is_false() {
                continue;
            }
            let candidate = self.and(current, pref)?;
            if !candidate.is_false() {
                current = candidate;
            }
        }
        Ok((current, evaluated))
    }

    /// Evaluates `id` under a concrete variable assignment.
    pub fn eval(&self, id: BddId, assignment: impl Fn(BddVar) -> bool) -> bool {
        let mut curr = id;
        let mut negated = false;
        while !curr.is_terminal() {
            if curr.is_complemented() {
                negated = !negated;
            }
            let node = self.nodes[curr.index()];
            curr = if assignment(node.var) {
                node.high
            } else {
                node.low
            };
        }
        curr.is_true() ^ negated
    }

    fn ite_fast_path(
        &mut self,
        cond: BddId,
        then_id: BddId,
        else_id: BddId,
    ) -> Result<Option<BddId>, BddLimitError> {
        if cond.is_true() {
            return Ok(Some(then_id));
        }
        if cond.is_false() {
            return Ok(Some(else_id));
        }
        if then_id == else_id {
            return Ok(Some(then_id));
        }
        if then_id.is_true() && else_id.is_false() {
            return Ok(Some(cond));
        }
        if then_id.is_false() && else_id.is_true() {
            return Ok(Some(cond.negate()));
        }
        if cond == then_id {
            return self.or(cond, else_id).map(Some);
        }
        if cond == else_id {
            return self.and(cond, then_id).map(Some);
        }
        Ok(None)
    }

    fn restrict_inner(
        &mut self,
        id: BddId,
        var: BddVar,
        value: bool,
        cache: &mut FxHashMap<BddId, BddId>,
    ) -> Result<BddId, BddLimitError> {
        if id.is_terminal() {
            return Ok(id);
        }
        let Some((node_var, node_low, node_high)) = self.node(id) else {
            return Ok(id);
        };
        if node_var > var {
            return Ok(id);
        }
        if node_var == var {
            return Ok(if value { node_high } else { node_low });
        }
        if let Some(&cached) = cache.get(&id) {
            return Ok(cached);
        }
        let low = self.restrict_inner(node_low, var, value, cache)?;
        let high = self.restrict_inner(node_high, var, value, cache)?;
        let res = self.mk(node_var, low, high)?;
        cache.insert(id, res);
        Ok(res)
    }

    fn exists_range_inner(
        &mut self,
        id: BddId,
        start_var: BddVar,
        end_var: BddVar,
        cache: &mut FxHashMap<BddId, BddId>,
    ) -> Result<BddId, BddLimitError> {
        if id.is_terminal() {
            return Ok(id);
        }
        let node = self.nodes[(id.0 >> 1) as usize];
        if node.var >= end_var {
            return Ok(id);
        }
        if let Some(&cached) = cache.get(&id) {
            return Ok(cached);
        }
        let (node_low, node_high) = if (id.0 & 1) != 0 {
            (BddId(node.low.0 ^ 1), BddId(node.high.0 ^ 1))
        } else {
            (node.low, node.high)
        };
        let res = if node.var >= start_var {
            if node_low.0 == 1 || node_high.0 == 1 {
                BddId::TRUE
            } else {
                let low = self.exists_range_inner(node_low, start_var, end_var, cache)?;
                if low.0 == 1 {
                    BddId::TRUE
                } else {
                    let high = self.exists_range_inner(node_high, start_var, end_var, cache)?;
                    self.or(low, high)?
                }
            }
        } else {
            let low = self.exists_range_inner(node_low, start_var, end_var, cache)?;
            let high = self.exists_range_inner(node_high, start_var, end_var, cache)?;
            self.mk(node.var, low, high)?
        };
        cache.insert(id, res);
        Ok(res)
    }

    fn exists_sorted(
        &mut self,
        id: BddId,
        vars: &[BddVar],
        cache: &mut FxHashMap<BddId, BddId>,
    ) -> Result<BddId, BddLimitError> {
        if id.is_terminal() || vars.is_empty() {
            return Ok(id);
        }
        let Some((node_var, node_low, node_high)) = self.node(id) else {
            return Ok(id);
        };
        let idx = vars.partition_point(|&v| v < node_var);
        let remaining = &vars[idx..];
        if remaining.is_empty() {
            return Ok(id);
        }
        if let Some(&cached) = cache.get(&id) {
            return Ok(cached);
        }
        let res = if remaining[0] == node_var {
            let low = self.exists_sorted(node_low, &remaining[1..], cache)?;
            let high = self.exists_sorted(node_high, &remaining[1..], cache)?;
            self.or(low, high)?
        } else {
            let low = self.exists_sorted(node_low, remaining, cache)?;
            let high = self.exists_sorted(node_high, remaining, cache)?;
            self.mk(node_var, low, high)?
        };
        cache.insert(id, res);
        Ok(res)
    }

    /// Conjoins `(var == value)` onto `tail` when `var` is strictly above every
    /// variable in `tail` (`var < top_var(tail)`), constructing the reduced node
    /// directly via `mk` without intermediate single-literal allocations.
    pub(crate) fn conj_var_above(
        &mut self,
        var: BddVar,
        value: bool,
        tail: BddId,
    ) -> Result<BddId, BddLimitError> {
        if tail.is_false() {
            return Ok(BddId::FALSE);
        }
        debug_assert!(tail.is_terminal() || var < self.nodes[tail.index()].var);
        if value {
            self.mk(var, BddId::FALSE, tail)
        } else {
            self.mk(var, tail, BddId::FALSE)
        }
    }

    /// Constructs or looks up the canonical ROBDD node `(var, low, high)` when `var`
    /// is strictly above all variables in `low` and `high`.
    pub(crate) fn mk_above(
        &mut self,
        var: BddVar,
        low: BddId,
        high: BddId,
    ) -> Result<BddId, BddLimitError> {
        debug_assert!(low.is_terminal() || var < self.nodes[low.index()].var);
        debug_assert!(high.is_terminal() || var < self.nodes[high.index()].var);
        self.mk(var, low, high)
    }

    fn mk(&mut self, var: BddVar, low: BddId, high: BddId) -> Result<BddId, BddLimitError> {
        if low == high {
            return Ok(low);
        }
        // Complement-edge canonicalization: `high` is always uncomplemented.
        let (complement, c_low, c_high) = if high.is_complemented() {
            (true, low.negate(), high.negate())
        } else {
            (false, low, high)
        };

        let hash = hash_node(var, c_low, c_high);
        if let Some(existing_slot) = self.find_unique_slot(hash, var, c_low, c_high) {
            let id = BddId::from_slot(existing_slot);
            return Ok(if complement { id.negate() } else { id });
        }

        if self.live_nodes >= self.max_nodes {
            return Err(BddLimitError {
                limit: self.max_nodes,
                attempted: self.live_nodes.saturating_add(1),
            });
        }

        if self.live_nodes.saturating_mul(4) >= self.slots.len().saturating_mul(3) {
            self.rehash_unique_table();
            self.maybe_grow_apply_caches();
        }

        let new_node = BddNode {
            var,
            mark_gen: self.gc_gen,
            low: c_low,
            high: c_high,
        };
        let slot = if let Some(recycled) = self.free_slots.pop() {
            self.nodes[recycled as usize] = new_node;
            recycled
        } else {
            let next_idx = self.nodes.len();
            // Reserve bit 0 for the complement flag (slot must fit in 31 bits).
            let Ok(raw_slot) = u32::try_from(next_idx) else {
                return Err(BddLimitError {
                    limit: self.max_nodes,
                    attempted: self.live_nodes.saturating_add(1),
                });
            };
            if raw_slot >= (1u32 << 31) {
                return Err(BddLimitError {
                    limit: self.max_nodes,
                    attempted: self.live_nodes.saturating_add(1),
                });
            }
            self.nodes.push(new_node);
            raw_slot
        };
        Self::insert_unique_slot(&mut self.ctrl, &mut self.slots, hash, slot);
        self.live_nodes += 1;

        let id = BddId::from_slot(slot);
        Ok(if complement { id.negate() } else { id })
    }

    fn find_unique_slot(&self, hash: u64, var: BddVar, low: BddId, high: BddId) -> Option<u32> {
        let tag = h2_tag(hash);
        let tag_splat = u64::from(tag).wrapping_mul(0x0101_0101_0101_0101);
        let group_mask = self.ctrl.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut group = ((hash as usize) >> 3) & group_mask;
        let mut step = 0usize;
        loop {
            let w = self.ctrl[group];
            let base = group << 3;
            let mut m = swar_eq_mask_8(w, tag_splat);
            while m != 0 {
                let offset = (m.trailing_zeros() >> 3) as usize;
                m &= m - 1;
                let slot = self.slots[base + offset];
                let n = self.nodes[slot as usize];
                if n.var == var && n.low == low && n.high == high {
                    return Some(slot);
                }
            }
            if (w & CTRL_EMPTY_WORD) != 0 {
                return None;
            }
            step += 1;
            group = (group + step) & group_mask;
        }
    }

    fn insert_unique_slot(ctrl: &mut [u64], slots: &mut [u32], hash: u64, slot: u32) {
        let tag = h2_tag(hash);
        let group_mask = ctrl.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut group = ((hash as usize) >> 3) & group_mask;
        let mut step = 0usize;
        loop {
            let w = ctrl[group];
            let empty = w & CTRL_EMPTY_WORD;
            if empty != 0 {
                let offset = (empty.trailing_zeros() >> 3) as usize;
                let shift = offset << 3;
                ctrl[group] = (w & !(0xFFu64 << shift)) | (u64::from(tag) << shift);
                slots[(group << 3) + offset] = slot;
                return;
            }
            step += 1;
            group = (group + step) & group_mask;
        }
    }

    fn rehash_unique_table(&mut self) {
        let new_slots_len = self.slots.len().saturating_mul(2);
        let mut new_ctrl = vec![CTRL_EMPTY_WORD; new_slots_len >> 3];
        let mut new_slots = vec![EMPTY_SLOT; new_slots_len];
        let nodes = &self.nodes;
        Self::for_each_occupied_slot(&self.ctrl, &self.slots, |slot| {
            let node = nodes[slot as usize];
            let hash = hash_node(node.var, node.low, node.high);
            Self::insert_unique_slot(&mut new_ctrl, &mut new_slots, hash, slot);
        });
        self.ctrl = new_ctrl;
        self.slots = new_slots;
    }

    fn maybe_grow_apply_caches(&mut self) {
        let cur_len = self.and_cache.len();
        if cur_len < MAX_APPLY_CAP && self.live_nodes > cur_len {
            let new_len = (cur_len * 2).min(MAX_APPLY_CAP);
            self.and_cache = vec![BinaryCacheEntry::EMPTY; new_len];
            if !self.xor_cache.is_empty() {
                self.xor_cache = vec![BinaryCacheEntry::EMPTY; new_len];
            }
            if !self.ite_cache.is_empty() {
                self.ite_cache = vec![IteCacheEntry::EMPTY; new_len];
            }
        }
    }

    fn node_var(&self, id: BddId) -> Option<BddVar> {
        if id.is_terminal() {
            None
        } else {
            Some(self.nodes[id.index()].var)
        }
    }

    fn top_var_two(&self, a: BddId, b: BddId) -> BddVar {
        match (self.node_var(a), self.node_var(b)) {
            (Some(va), Some(vb)) => va.min(vb),
            (Some(va), None) => va,
            (None, Some(vb)) => vb,
            (None, None) => BddVar::MAX,
        }
    }

    fn top_var_three(&self, a: BddId, b: BddId, c: BddId) -> BddVar {
        let mut best: Option<BddVar> = None;
        for id in [a, b, c] {
            if let Some(v) = self.node_var(id) {
                best = Some(match best {
                    Some(cur) => cur.min(v),
                    None => v,
                });
            }
        }
        best.unwrap_or(BddVar::MAX)
    }

    fn split(&self, id: BddId, var: BddVar) -> (BddId, BddId) {
        if id.is_terminal() {
            return (id, id);
        }
        let node = self.nodes[id.index()];
        if node.var == var {
            if id.is_complemented() {
                (node.low.negate(), node.high.negate())
            } else {
                (node.low, node.high)
            }
        } else {
            (id, id)
        }
    }
}

#[inline]
const fn swar_eq_mask_8(word: u64, tag_splat: u64) -> u64 {
    let x = word ^ tag_splat;
    x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
}

fn is_contiguous_ascending(vars: &[BddVar]) -> bool {
    if vars.is_empty() {
        return false;
    }
    let start = vars[0];
    for (i, &v) in vars.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        if i > usize::from(BddVar::MAX) || v != start.saturating_add(i as BddVar) {
            return false;
        }
    }
    true
}

#[inline]
const fn ordered_pair(a: BddId, b: BddId) -> (BddId, BddId) {
    if a.0 <= b.0 { (a, b) } else { (b, a) }
}

#[inline]
const fn hash_node(var: BddVar, low: BddId, high: BddId) -> u64 {
    let mut h = (var as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^= (low.0 as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h = h.rotate_left(27);
    h ^= (high.0 as u64).wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^= h >> 31;
    h
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn h2_tag(hash: u64) -> u8 {
    ((hash >> 57) as u8) & 0x7F
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn hash_pair(a: BddId, b: BddId) -> usize {
    let mut h = ((a.0 as u64) << 32) | (b.0 as u64);
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h as usize
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn hash_triple(a: BddId, b: BddId, c: BddId) -> usize {
    let mut h = (a.0 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^= (b.0 as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h = h.rotate_left(23);
    h ^= (c.0 as u64).wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^= h >> 29;
    h as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_bits_u32(
        arena: &mut BddArena,
        start_var: BddVar,
        bits: u32,
        prefix_len: u8,
    ) -> BddId {
        let mut acc = BddId::TRUE;
        for bit in (0..prefix_len).rev() {
            let val = ((bits >> (31 - bit)) & 1) != 0;
            acc = arena
                .conj_var_above(start_var + u16::from(bit), val, acc)
                .expect("encode bit");
        }
        acc
    }

    #[test]
    fn fixed_leading_bits_u32_and_u128_extract_exact_prefixes() {
        let mut arena = BddArena::new();
        assert_eq!(arena.fixed_leading_bits_u32(BddId::FALSE, 1, 32), None);
        assert_eq!(
            arena.fixed_leading_bits_u32(BddId::TRUE, 1, 32),
            Some((0, 0))
        );

        // /24 prefix with an extra constraint on a lower variable (e.g. dst_port at var 137).
        let ip_24 = u32::from_be_bytes([172, 43, 214, 0]);
        let p24 = encode_bits_u32(&mut arena, 1, ip_24, 24);
        let port_bit = arena.literal(137, true).expect("port bit");
        let p24_with_port = arena.and(p24, port_bit).expect("and");
        assert_eq!(
            arena.fixed_leading_bits_u32(p24_with_port, 1, 32),
            Some((ip_24, 24))
        );

        // /32 exact host.
        let ip_32 = u32::from_be_bytes([10, 20, 30, 40]);
        let p32 = encode_bits_u32(&mut arena, 1, ip_32, 32);
        assert_eq!(arena.fixed_leading_bits_u32(p32, 1, 32), Some((ip_32, 32)));

        // Union of adjacent /24s (10.1.2.0/24 || 10.1.3.0/24) collapses to 10.1.2.0/23.
        let a = encode_bits_u32(&mut arena, 1, u32::from_be_bytes([10, 1, 2, 0]), 24);
        let b = encode_bits_u32(&mut arena, 1, u32::from_be_bytes([10, 1, 3, 0]), 24);
        let union = arena.or(a, b).expect("or");
        assert_eq!(
            arena.fixed_leading_bits_u32(union, 1, 32),
            Some((u32::from_be_bytes([10, 1, 2, 0]), 23))
        );

        // IPv6 /48 extraction.
        let v6_bits: u128 = 0x2001_0db8_abcd_0000_0000_0000_0000_0000;
        let mut v6_bdd = BddId::TRUE;
        for bit in (0..48u8).rev() {
            let val = ((v6_bits >> (127 - bit)) & 1) != 0;
            v6_bdd = arena
                .conj_var_above(1 + u16::from(bit), val, v6_bdd)
                .expect("encode v6 bit");
        }
        assert_eq!(
            arena.fixed_leading_bits_u128(v6_bdd, 1, 128),
            Some((v6_bits, 48))
        );
    }

    #[test]
    fn collect_garbage_since_preserves_pinned_prefix_and_reclaims_scoped_garbage() {
        let mut arena = BddArena::new();
        // Caller-owned BDD created before the scoped operation.
        let caller_bdd = encode_bits_u32(&mut arena, 1, u32::from_be_bytes([192, 168, 1, 0]), 24);
        let pinned_prefix = arena.allocated_slots();

        // Scoped operation allocates many temporary BDDs and retains only one root.
        let mut kept = BddId::FALSE;
        for i in 0u8..120 {
            let tmp = encode_bits_u32(&mut arena, 1, u32::from_be_bytes([10, i, i, 0]), 24);
            let combined = arena.or(kept, tmp).expect("or");
            if i == 119 {
                kept = tmp;
            } else {
                // Keep `combined` dead after next iteration.
                let _ = combined;
            }
        }
        let before = arena.node_count();
        // Deliberately omit `caller_bdd` from `roots`: `pinned_prefix` must keep it alive!
        let freed = arena.collect_garbage_since(pinned_prefix, &[kept]);
        assert!(freed > 0, "expected dead scoped nodes to be freed");
        assert!(arena.node_count() < before);

        // Verify both `caller_bdd` and `kept` remain 100% intact.
        assert_eq!(
            arena.fixed_leading_bits_u32(caller_bdd, 1, 32),
            Some((u32::from_be_bytes([192, 168, 1, 0]), 24))
        );
        assert_eq!(
            arena.fixed_leading_bits_u32(kept, 1, 32),
            Some((u32::from_be_bytes([10, 119, 119, 0]), 24))
        );
    }
}
