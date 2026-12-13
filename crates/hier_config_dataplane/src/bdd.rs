//! Arena-backed Reduced Ordered Binary Decision Diagram (ROBDD) engine.
//!
//! All decision nodes live in a contiguous arena (`Vec<BddNode>`) deduplicated by a
//! hash-consed unique table. Every boolean operation maintains the two ROBDD invariants:
//!
//! 1. **Ordering**: every child of a node with variable `v` is either a terminal or has
//!    variable `v' > v`.
//! 2. **Reduction**: no node has `low == high`, and no two nodes share `(var, low, high)`.
//!
//! Consequently, semantically equivalent boolean functions are guaranteed to share the
//! exact same [`BddId`], making equivalence checks `O(1)` (`a == b`).

use std::error::Error;
use std::fmt;

use rustc_hash::{FxBuildHasher, FxHashMap};

const INITIAL_ARENA_CAPACITY: usize = 512;

/// Variable index in a [`BddArena`]. Smaller indices appear closer to the root.
pub type BddVar = u16;

/// Default maximum number of non-terminal BDD nodes allowed in a [`BddArena`].
pub const DEFAULT_MAX_BDD_NODES: usize = 1_000_000;

/// Compact handle identifying a node (or terminal) in a [`BddArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BddId(u32);

impl BddId {
    /// Terminal node representing boolean `false` (empty set).
    pub const FALSE: Self = Self(0);
    /// Terminal node representing boolean `true` (universal set).
    pub const TRUE: Self = Self(1);

    /// Returns `true` if this handle is the `FALSE` terminal.
    pub const fn is_false(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if this handle is the `TRUE` terminal.
    pub const fn is_true(self) -> bool {
        self.0 == 1
    }

    /// Returns `true` if this handle is either `FALSE` or `TRUE`.
    pub const fn is_terminal(self) -> bool {
        self.0 < 2
    }

    /// Returns the underlying arena index.
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Error returned when a BDD operation would exceed the arena's configured node budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BddLimitError {
    /// Configured maximum number of non-terminal decision nodes.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct BddNode {
    var: BddVar,
    low: BddId,
    high: BddId,
}

/// Arena-allocated Reduced Ordered Binary Decision Diagram manager.
#[derive(Debug, Clone)]
pub struct BddArena {
    nodes: Vec<BddNode>,
    unique: FxHashMap<(BddVar, BddId, BddId), BddId>,
    not_cache: FxHashMap<BddId, BddId>,
    and_cache: FxHashMap<(BddId, BddId), BddId>,
    or_cache: FxHashMap<(BddId, BddId), BddId>,
    xor_cache: FxHashMap<(BddId, BddId), BddId>,
    ite_cache: FxHashMap<(BddId, BddId, BddId), BddId>,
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

    /// Creates a new arena allowing at most `max_nodes` non-terminal decision nodes.
    pub fn with_max_nodes(max_nodes: usize) -> Self {
        let sentinel_false = BddNode {
            var: BddVar::MAX,
            low: BddId::FALSE,
            high: BddId::FALSE,
        };
        let sentinel_true = BddNode {
            var: BddVar::MAX,
            low: BddId::TRUE,
            high: BddId::TRUE,
        };
        let cap = max_nodes.min(INITIAL_ARENA_CAPACITY);
        let mut nodes = Vec::with_capacity(cap.saturating_add(2));
        nodes.push(sentinel_false);
        nodes.push(sentinel_true);
        Self {
            nodes,
            unique: FxHashMap::with_capacity_and_hasher(cap, FxBuildHasher),
            not_cache: FxHashMap::with_capacity_and_hasher(cap / 2, FxBuildHasher),
            and_cache: FxHashMap::with_capacity_and_hasher(cap, FxBuildHasher),
            or_cache: FxHashMap::with_capacity_and_hasher(cap, FxBuildHasher),
            xor_cache: FxHashMap::default(),
            ite_cache: FxHashMap::default(),
            max_nodes,
        }
    }

    /// Returns the number of allocated non-terminal decision nodes.
    pub const fn node_count(&self) -> usize {
        self.nodes.len().saturating_sub(2)
    }

    /// Returns the configured maximum number of non-terminal decision nodes.
    pub const fn max_nodes(&self) -> usize {
        self.max_nodes
    }

    /// Updates the maximum number of non-terminal decision nodes allowed.
    pub const fn set_max_nodes(&mut self, max_nodes: usize) {
        self.max_nodes = max_nodes;
    }

    /// Returns `(var, low, high)` for a non-terminal node, or `None` for terminals.
    pub fn node(&self, id: BddId) -> Option<(BddVar, BddId, BddId)> {
        if id.is_terminal() {
            return None;
        }
        self.nodes.get(id.index()).map(|n| (n.var, n.low, n.high))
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

    /// Returns the logical negation `!id`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn not(&mut self, id: BddId) -> Result<BddId, BddLimitError> {
        if id.is_false() {
            return Ok(BddId::TRUE);
        }
        if id.is_true() {
            return Ok(BddId::FALSE);
        }
        if let Some(&cached) = self.not_cache.get(&id) {
            return Ok(cached);
        }
        let node = self.nodes[id.index()];
        let low = self.not(node.low)?;
        let high = self.not(node.high)?;
        let res = self.mk(node.var, low, high)?;
        self.not_cache.insert(id, res);
        Ok(res)
    }

    /// Returns the logical conjunction `a && b`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn and(&mut self, a: BddId, b: BddId) -> Result<BddId, BddLimitError> {
        if a.is_false() || b.is_false() {
            return Ok(BddId::FALSE);
        }
        if a.is_true() {
            return Ok(b);
        }
        if b.is_true() || a == b {
            return Ok(a);
        }
        let key = ordered_pair(a, b);
        if let Some(&cached) = self.and_cache.get(&key) {
            return Ok(cached);
        }
        let top = self.top_var_two(a, b);
        let (a_lo, a_hi) = self.split(a, top);
        let (b_lo, b_hi) = self.split(b, top);
        let low = self.and(a_lo, b_lo)?;
        let high = self.and(a_hi, b_hi)?;
        let res = self.mk(top, low, high)?;
        self.and_cache.insert(key, res);
        Ok(res)
    }

    /// Returns the logical disjunction `a || b`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn or(&mut self, a: BddId, b: BddId) -> Result<BddId, BddLimitError> {
        if a.is_true() || b.is_true() {
            return Ok(BddId::TRUE);
        }
        if a.is_false() {
            return Ok(b);
        }
        if b.is_false() || a == b {
            return Ok(a);
        }
        let key = ordered_pair(a, b);
        if let Some(&cached) = self.or_cache.get(&key) {
            return Ok(cached);
        }
        let top = self.top_var_two(a, b);
        let (a_lo, a_hi) = self.split(a, top);
        let (b_lo, b_hi) = self.split(b, top);
        let low = self.or(a_lo, b_lo)?;
        let high = self.or(a_hi, b_hi)?;
        let res = self.mk(top, low, high)?;
        self.or_cache.insert(key, res);
        Ok(res)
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
            return self.not(b);
        }
        if b.is_true() {
            return self.not(a);
        }
        if a == b {
            return Ok(BddId::FALSE);
        }
        let key = ordered_pair(a, b);
        if let Some(&cached) = self.xor_cache.get(&key) {
            return Ok(cached);
        }
        let top = self.top_var_two(a, b);
        let (a_lo, a_hi) = self.split(a, top);
        let (b_lo, b_hi) = self.split(b, top);
        let low = self.xor(a_lo, b_lo)?;
        let high = self.xor(a_hi, b_hi)?;
        let res = self.mk(top, low, high)?;
        self.xor_cache.insert(key, res);
        Ok(res)
    }

    /// Returns the logical implication `a -> b` (`!a || b`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn implies(&mut self, a: BddId, b: BddId) -> Result<BddId, BddLimitError> {
        let not_a = self.not(a)?;
        self.or(not_a, b)
    }

    /// Returns the set difference `a && !b`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn diff(&mut self, a: BddId, b: BddId) -> Result<BddId, BddLimitError> {
        let not_b = self.not(b)?;
        self.and(a, not_b)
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
        let key = (cond, then_id, else_id);
        if let Some(&cached) = self.ite_cache.get(&key) {
            return Ok(cached);
        }
        let top = self.top_var_three(cond, then_id, else_id);
        let (c_lo, c_hi) = self.split(cond, top);
        let (t_lo, t_hi) = self.split(then_id, top);
        let (e_lo, e_hi) = self.split(else_id, top);
        let low = self.ite(c_lo, t_lo, e_lo)?;
        let high = self.ite(c_hi, t_hi, e_hi)?;
        let res = self.mk(top, low, high)?;
        self.ite_cache.insert(key, res);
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
        let mut cache = FxHashMap::default();
        self.restrict_inner(id, var, value, &mut cache)
    }

    /// Existentially quantifies a single variable `var` out of `id`: `id[var=0] || id[var=1]`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if allocating new nodes would exceed `max_nodes`.
    pub fn exists_var(&mut self, id: BddId, var: BddVar) -> Result<BddId, BddLimitError> {
        self.exists(id, &[var])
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
        let neg = self.not(id)?;
        let ex = self.exists(neg, vars)?;
        self.not(ex)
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
            let node = self.nodes[curr.index()];
            if node.low.is_false() {
                assignment.push((node.var, true));
                curr = node.high;
            } else {
                assignment.push((node.var, false));
                curr = node.low;
            }
        }
        Some(assignment)
    }

    /// Evaluates `id` under a concrete variable assignment.
    pub fn eval(&self, id: BddId, assignment: impl Fn(BddVar) -> bool) -> bool {
        let mut curr = id;
        while !curr.is_terminal() {
            let node = self.nodes[curr.index()];
            curr = if assignment(node.var) {
                node.high
            } else {
                node.low
            };
        }
        curr.is_true()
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
            return self.not(cond).map(Some);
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
        let node = self.nodes[id.index()];
        if node.var > var {
            return Ok(id);
        }
        if node.var == var {
            return Ok(if value { node.high } else { node.low });
        }
        if let Some(&cached) = cache.get(&id) {
            return Ok(cached);
        }
        let low = self.restrict_inner(node.low, var, value, cache)?;
        let high = self.restrict_inner(node.high, var, value, cache)?;
        let res = self.mk(node.var, low, high)?;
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
        let node = self.nodes[id.index()];
        let idx = vars.partition_point(|&v| v < node.var);
        let remaining = &vars[idx..];
        if remaining.is_empty() {
            return Ok(id);
        }
        if let Some(&cached) = cache.get(&id) {
            return Ok(cached);
        }
        let res = if remaining[0] == node.var {
            let low = self.exists_sorted(node.low, &remaining[1..], cache)?;
            let high = self.exists_sorted(node.high, &remaining[1..], cache)?;
            self.or(low, high)?
        } else {
            let low = self.exists_sorted(node.low, remaining, cache)?;
            let high = self.exists_sorted(node.high, remaining, cache)?;
            self.mk(node.var, low, high)?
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
        debug_assert!(self.node_var(tail).is_none_or(|tv| var < tv));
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
        debug_assert!(self.node_var(low).is_none_or(|tv| var < tv));
        debug_assert!(self.node_var(high).is_none_or(|tv| var < tv));
        self.mk(var, low, high)
    }

    fn mk(&mut self, var: BddVar, low: BddId, high: BddId) -> Result<BddId, BddLimitError> {
        if low == high {
            return Ok(low);
        }
        let key = (var, low, high);
        if let Some(&existing) = self.unique.get(&key) {
            return Ok(existing);
        }
        let current = self.node_count();
        let next_idx = self.nodes.len();
        let Ok(raw_id) = u32::try_from(next_idx) else {
            return Err(BddLimitError {
                limit: self.max_nodes,
                attempted: current.saturating_add(1),
            });
        };
        if current >= self.max_nodes {
            return Err(BddLimitError {
                limit: self.max_nodes,
                attempted: current.saturating_add(1),
            });
        }
        let id = BddId(raw_id);
        self.nodes.push(BddNode { var, low, high });
        self.unique.insert(key, id);
        Ok(id)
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
            (node.low, node.high)
        } else {
            (id, id)
        }
    }
}

const fn ordered_pair(a: BddId, b: BddId) -> (BddId, BddId) {
    if a.0 <= b.0 { (a, b) } else { (b, a) }
}
