use super::{
    ACCEPT_COMPACT_ACTIONS, BTreeMap, BddArena, BddId, BddLimitError, CompactBoundAction,
    FibAction, FibDeviceBinding, FxHashMap, HeaderSpace, IpFamily, VAR_IP_VERSION,
};

/// Arena-backed binary prefix trie supporting Longest-Prefix Match (LPM) lookups.
/// Stores compact `u32` action-set indices (`NO_VALUE` when a node has no entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixTrie {
    nodes: Vec<TrieNode>,
    pub(super) len: usize,
}

const NO_CHILD: u32 = u32::MAX;
pub(super) const NO_VALUE: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrieNode {
    children: [u32; 2],
    value: u32,
}

const _: () = assert!(size_of::<TrieNode>() == 12);

impl TrieNode {
    const fn empty() -> Self {
        Self {
            children: [NO_CHILD, NO_CHILD],
            value: NO_VALUE,
        }
    }
}

impl PrefixTrie {
    pub(super) fn new() -> Self {
        Self {
            nodes: vec![TrieNode::empty()],
            len: 0,
        }
    }

    pub fn with_capacity(cap: usize) -> Self {
        let mut nodes = Vec::with_capacity(cap.max(1));
        nodes.push(TrieNode::empty());
        Self { nodes, len: 0 }
    }

    #[inline]
    pub fn insert<F: IpFamily>(&mut self, bits: F::Bits, prefix_len: u8, value: u32) {
        let len = prefix_len.min(F::BITS);
        let mut idx = 0usize;
        for bit_pos in 0..len {
            let bit = usize::from(F::bit_at(bits, bit_pos));
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                let next_idx = self.nodes.len();
                self.nodes.push(TrieNode::empty());
                self.nodes[idx].children[bit] =
                    u32::try_from(next_idx).unwrap_or_else(|_| unreachable!());
                idx = next_idx;
            } else {
                idx = next as usize;
            }
        }
        if self.nodes[idx].value == NO_VALUE {
            self.len += 1;
        }
        self.nodes[idx].value = value;
    }

    /// Returns `true` if the exact prefix `(bits, prefix_len)` is stored in this trie
    /// with value `expected_val`.
    #[inline]
    pub(super) fn contains_exact<F: IpFamily>(
        &self,
        bits: F::Bits,
        prefix_len: u8,
        expected_val: u32,
    ) -> bool {
        if self.len == 0 {
            return false;
        }
        let len = prefix_len.min(F::BITS);
        let mut idx = 0usize;
        for bit_pos in 0..len {
            let bit = usize::from(F::bit_at(bits, bit_pos));
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                return false;
            }
            idx = next as usize;
        }
        self.nodes[idx].value == expected_val
    }

    #[inline]
    fn push_children<F: IpFamily>(
        node: &TrieNode,
        bits: F::Bits,
        depth: u8,
        stack: &mut Vec<(usize, F::Bits, u8)>,
    ) {
        if depth < F::BITS {
            if node.children[1] != NO_CHILD {
                stack.push((
                    node.children[1] as usize,
                    F::set_bit(bits, depth),
                    depth + 1,
                ));
            }
            if node.children[0] != NO_CHILD {
                stack.push((node.children[0] as usize, bits, depth + 1));
            }
        }
    }

    /// Visits every `(F::IrPrefix, value)` stored in this trie that is strictly more specific
    /// than `(q_net_bits, q_len)`, returning the deepest fallback `(len, value)` at `depth <= q_len`.
    /// Stops early and returns `Err(())` if `f` returns `false`.
    pub(super) fn query_constrained<F: IpFamily>(
        &self,
        q_net_bits: F::Bits,
        q_len: u8,
        mut f: impl FnMut(F::IrPrefix, u32) -> bool,
    ) -> Result<(i16, u32), ()> {
        if self.len == 0 {
            return Ok((-1, NO_VALUE));
        }
        let mut idx = 0usize;
        let root_val = self.nodes[0].value;
        let mut best_val = root_val;
        let mut best_len: i16 = if root_val == NO_VALUE { -1 } else { 0 };
        let mut reached = true;
        for bit_pos in 0..q_len {
            let bit = usize::from(F::bit_at(q_net_bits, bit_pos));
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                reached = false;
                break;
            }
            idx = next as usize;
            let val = self.nodes[idx].value;
            if val != NO_VALUE {
                best_val = val;
                best_len = i16::from(bit_pos) + 1;
            }
        }
        if reached && q_len < F::BITS {
            let mut stack: Vec<(usize, F::Bits, u8)> =
                Vec::with_capacity(usize::from(F::BITS - q_len) + 1);
            Self::push_children::<F>(&self.nodes[idx], q_net_bits, q_len, &mut stack);
            while let Some((cur, bits, depth)) = stack.pop() {
                let n = &self.nodes[cur];
                if n.value != NO_VALUE {
                    let prefix =
                        F::ir_prefix_from_bits(bits, depth).unwrap_or_else(|| unreachable!());
                    if !f(prefix, n.value) {
                        return Err(());
                    }
                }
                Self::push_children::<F>(n, bits, depth, &mut stack);
            }
        }
        Ok((best_len, best_val))
    }

    /// Visits every `(F::IrPrefix, value)` stored in this trie via iterative pre-order DFS
    /// (ascending bit-path order, zero recursion).
    #[inline]
    pub(super) fn for_each<F: IpFamily>(&self, mut f: impl FnMut(F::IrPrefix, u32)) {
        if self.len == 0 {
            return;
        }
        let mut stack: Vec<(usize, F::Bits, u8)> = Vec::with_capacity(usize::from(F::BITS) + 1);
        stack.push((0, F::zero_bits(), 0));
        while let Some((idx, bits, depth)) = stack.pop() {
            let node = &self.nodes[idx];
            if node.value != NO_VALUE {
                let prefix = F::ir_prefix_from_bits(bits, depth).unwrap_or_else(|| unreachable!());
                f(prefix, node.value);
            }
            Self::push_children::<F>(node, bits, depth, &mut stack);
        }
    }

    #[inline]
    pub(super) fn collect_entries<F: IpFamily>(&self) -> Vec<(F::IrPrefix, u32)> {
        let mut out = Vec::with_capacity(self.len);
        self.for_each::<F>(|prefix, id| out.push((prefix, id)));
        out
    }

    /// Encodes the exact BDD of `dst_ip`s matching at least one prefix in `self` with `prefix_len > 0`.
    pub(super) fn compile_explicit_dst_bdd<F: IpFamily>(
        &self,
        arena: &mut BddArena,
    ) -> Result<BddId, BddLimitError> {
        if self.len == 0 {
            return Ok(BddId::FALSE);
        }
        let mut union = BddId::FALSE;
        let mut stack: Vec<(usize, F::Bits, u8)> = Vec::with_capacity(usize::from(F::BITS) + 1);
        Self::push_children::<F>(&self.nodes[0], F::zero_bits(), 0, &mut stack);
        while let Some((idx, bits, depth)) = stack.pop() {
            let node = &self.nodes[idx];
            if node.value != NO_VALUE {
                if let Ok(hs_pfx) = F::prefix_new(F::bits_to_addr(bits), depth) {
                    let bdd = F::encode_dst_prefix_bdd(arena, hs_pfx)?;
                    union = arena.or(union, bdd)?;
                }
                continue;
            }
            Self::push_children::<F>(node, bits, depth, &mut stack);
        }
        Ok(union)
    }

    #[inline]
    pub(super) fn lookup_with_len<F: IpFamily>(&self, bits: F::Bits) -> (i16, u32) {
        let mut idx = 0usize;
        let root_val = self.nodes[0].value;
        let mut best_val = root_val;
        let mut best_len: i16 = if root_val == NO_VALUE { -1 } else { 0 };
        for bit_pos in 0..F::BITS {
            let bit = usize::from(F::bit_at(bits, bit_pos));
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                break;
            }
            idx = next as usize;
            let val = self.nodes[idx].value;
            if val != NO_VALUE {
                best_val = val;
                best_len = i16::from(bit_pos) + 1;
            }
        }
        (best_len, best_val)
    }

    pub(super) fn lookup_v4_batch8(&self, ips: [u32; 8]) -> [(i16, u32); 8] {
        let root_val = self.nodes[0].value;
        let root_len: i16 = if root_val == NO_VALUE { -1 } else { 0 };
        let mut idx = [0usize; 8];
        let mut best_val = [root_val; 8];
        let mut best_len = [root_len; 8];
        let mut active_mask: u8 = 0xFF;

        for bit_pos in 0..32u8 {
            if active_mask == 0 {
                break;
            }
            let shift = u32::from(31 - bit_pos);
            let bits = hier_config_simd::extract_bit_u32x8_simd(ips, shift);
            let mut m = active_mask;
            while m != 0 {
                let lane = m.trailing_zeros() as usize;
                m &= m - 1;
                let next = self.nodes[idx[lane]].children[bits[lane] as usize];
                if next == NO_CHILD {
                    active_mask &= !(1u8 << lane);
                } else {
                    let next_idx = next as usize;
                    idx[lane] = next_idx;
                    let val = self.nodes[next_idx].value;
                    if val != NO_VALUE {
                        best_val[lane] = val;
                        best_len[lane] = i16::from(bit_pos) + 1;
                    }
                }
            }
        }
        std::array::from_fn(|lane| (best_len[lane], best_val[lane]))
    }
}

fn lookup_bdd_compact_action_set<'a>(
    set_id: u32,
    bound_actions: &'a [CompactBoundAction],
    bound_offsets: &[(u32, u16)],
    local_bound_actions: &'a [CompactBoundAction],
    local_bound_offsets: &[(u32, u16)],
) -> &'a [CompactBoundAction] {
    let idx = set_id as usize;
    if idx < bound_offsets.len() {
        let (start, len) = bound_offsets[idx];
        let s = start as usize;
        &bound_actions[s..s + usize::from(len)]
    } else if idx < bound_offsets.len() + local_bound_offsets.len() {
        let (start, len) = local_bound_offsets[idx - bound_offsets.len()];
        let s = start as usize;
        &local_bound_actions[s..s + usize::from(len)]
    } else {
        &ACCEPT_COMPACT_ACTIONS
    }
}

enum TrieEvalResult {
    Single(Option<u32>, BddId),
    Multi(Vec<(Option<u32>, BddId)>),
}

impl TrieEvalResult {
    const fn as_slice<'a>(
        &'a self,
        scratch: &'a mut [(Option<u32>, BddId); 1],
    ) -> &'a [(Option<u32>, BddId)] {
        match self {
            Self::Single(k, b) => {
                scratch[0] = (*k, *b);
                scratch
            }
            Self::Multi(v) => v.as_slice(),
        }
    }
}

impl PrefixTrie {
    /// Compiles the prefix trie into raw `(action_tag, BddId)` partitions plus default BDD.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its configured BDD node limit.
    pub fn compile_bdd_partition_raw(
        &self,
        is_v6: bool,
        arena: &mut BddArena,
    ) -> Result<(Vec<(u32, BddId)>, BddId), BddLimitError> {
        let root_eval = self.eval_bdd(arena, 0, 0, None)?;
        let mut no_route = BddId::FALSE;
        let mut scratch = [(None, BddId::FALSE); 1];
        let entries = root_eval.as_slice(&mut scratch);
        let mut by_action_set = Vec::with_capacity(entries.len());
        for &(opt_id, raw_bdd) in entries {
            let wrapped = arena.conj_var_above(VAR_IP_VERSION, is_v6, raw_bdd)?;
            if let Some(set_id) = opt_id {
                by_action_set.push((set_id, wrapped));
            } else {
                no_route = wrapped;
            }
        }
        Ok((by_action_set, no_route))
    }

    fn eval_bdd(
        &self,
        arena: &mut BddArena,
        idx: usize,
        bit_pos: u8,
        inherited: Option<u32>,
    ) -> Result<TrieEvalResult, BddLimitError> {
        let raw_val = self.nodes[idx].value;
        let effective = if raw_val == NO_VALUE {
            inherited
        } else {
            Some(raw_val)
        };
        let [c0, c1] = self.nodes[idx].children;
        if c0 == NO_CHILD && c1 == NO_CHILD {
            return Ok(TrieEvalResult::Single(effective, BddId::TRUE));
        }

        let var = HeaderSpace::dst_ip_var(u16::from(bit_pos));
        if c0 == NO_CHILD {
            let right = self.eval_bdd(arena, c1 as usize, bit_pos + 1, effective)?;
            return merge_single_side(arena, var, effective, right, true);
        }
        if c1 == NO_CHILD {
            let left = self.eval_bdd(arena, c0 as usize, bit_pos + 1, effective)?;
            return merge_single_side(arena, var, effective, left, false);
        }

        let left = self.eval_bdd(arena, c0 as usize, bit_pos + 1, effective)?;
        let right = self.eval_bdd(arena, c1 as usize, bit_pos + 1, effective)?;

        if let (TrieEvalResult::Single(kl, bl), TrieEvalResult::Single(kr, br)) = (&left, &right) {
            if kl == kr {
                return Ok(TrieEvalResult::Single(*kl, arena.mk_above(var, *bl, *br)?));
            }
            let bdd_l = arena.mk_above(var, *bl, BddId::FALSE)?;
            let bdd_r = arena.mk_above(var, BddId::FALSE, *br)?;
            let ordered = if kl < kr {
                [(*kl, bdd_l), (*kr, bdd_r)]
            } else {
                [(*kr, bdd_r), (*kl, bdd_l)]
            };
            let merged = ordered.into_iter().filter(|(_, b)| !b.is_false()).collect();
            return Ok(TrieEvalResult::Multi(merged));
        }

        let mut single_l = [(None, BddId::FALSE); 1];
        let mut single_r = [(None, BddId::FALSE); 1];
        merge_eval_slices(
            arena,
            var,
            left.as_slice(&mut single_l),
            right.as_slice(&mut single_r),
        )
        .map(TrieEvalResult::Multi)
    }
}

fn merge_single_side(
    arena: &mut BddArena,
    var: u16,
    fallback: Option<u32>,
    child: TrieEvalResult,
    child_is_high: bool,
) -> Result<TrieEvalResult, BddLimitError> {
    match child {
        TrieEvalResult::Single(kc, bc) => {
            if kc == fallback {
                let (low, high) = if child_is_high {
                    (BddId::TRUE, bc)
                } else {
                    (bc, BddId::TRUE)
                };
                return Ok(TrieEvalResult::Single(kc, arena.mk_above(var, low, high)?));
            }
            let (fb_bdd, ch_bdd) = if child_is_high {
                (
                    arena.mk_above(var, BddId::TRUE, BddId::FALSE)?,
                    arena.mk_above(var, BddId::FALSE, bc)?,
                )
            } else {
                (
                    arena.mk_above(var, BddId::FALSE, BddId::TRUE)?,
                    arena.mk_above(var, bc, BddId::FALSE)?,
                )
            };
            let ordered = if fallback < kc {
                [(fallback, fb_bdd), (kc, ch_bdd)]
            } else {
                [(kc, ch_bdd), (fallback, fb_bdd)]
            };
            let merged = ordered.into_iter().filter(|(_, b)| !b.is_false()).collect();
            Ok(TrieEvalResult::Multi(merged))
        }
        TrieEvalResult::Multi(mut entries) => {
            let mut insert_pos = None;
            let mut found_fallback = false;
            for (idx, (k, b)) in entries.iter_mut().enumerate() {
                if *k == fallback {
                    found_fallback = true;
                    *b = if child_is_high {
                        arena.mk_above(var, BddId::TRUE, *b)?
                    } else {
                        arena.mk_above(var, *b, BddId::TRUE)?
                    };
                } else {
                    if !found_fallback && insert_pos.is_none() && *k > fallback {
                        insert_pos = Some(idx);
                    }
                    *b = if child_is_high {
                        arena.mk_above(var, BddId::FALSE, *b)?
                    } else {
                        arena.mk_above(var, *b, BddId::FALSE)?
                    };
                }
            }
            if !found_fallback {
                let fb_bdd = if child_is_high {
                    arena.mk_above(var, BddId::TRUE, BddId::FALSE)?
                } else {
                    arena.mk_above(var, BddId::FALSE, BddId::TRUE)?
                };
                if !fb_bdd.is_false() {
                    let pos = insert_pos.unwrap_or(entries.len());
                    entries.insert(pos, (fallback, fb_bdd));
                }
            }
            entries.retain(|(_, b)| !b.is_false());
            Ok(TrieEvalResult::Multi(entries))
        }
    }
}

fn merge_eval_slices(
    arena: &mut BddArena,
    var: u16,
    left_slice: &[(Option<u32>, BddId)],
    right_slice: &[(Option<u32>, BddId)],
) -> Result<Vec<(Option<u32>, BddId)>, BddLimitError> {
    let mut merged = Vec::with_capacity(left_slice.len().max(right_slice.len()));
    let mut i = 0usize;
    let mut j = 0usize;
    while i < left_slice.len() && j < right_slice.len() {
        let (kl, bl) = left_slice[i];
        let (kr, br) = right_slice[j];
        let (key, low, high) = match kl.cmp(&kr) {
            std::cmp::Ordering::Less => {
                i += 1;
                (kl, bl, BddId::FALSE)
            }
            std::cmp::Ordering::Greater => {
                j += 1;
                (kr, BddId::FALSE, br)
            }
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
                (kl, bl, br)
            }
        };
        let bdd = arena.mk_above(var, low, high)?;
        if !bdd.is_false() {
            merged.push((key, bdd));
        }
    }
    for &(kl, bl) in &left_slice[i..] {
        let bdd = arena.mk_above(var, bl, BddId::FALSE)?;
        if !bdd.is_false() {
            merged.push((kl, bdd));
        }
    }
    for &(kr, br) in &right_slice[j..] {
        let bdd = arena.mk_above(var, BddId::FALSE, br)?;
        if !bdd.is_false() {
            merged.push((kr, bdd));
        }
    }
    Ok(merged)
}

#[inline]
const fn overlay_bit_is_set(bits: u128, bit_pos: u8, total_bits: u8) -> bool {
    ((bits >> (total_bits - 1 - bit_pos)) & 1) != 0
}

fn eval_bdd_with_overlay(
    trie: &PrefixTrie,
    arena: &mut BddArena,
    trie_idx: Option<usize>,
    bit_pos: u8,
    total_bits: u8,
    inherited: Option<u32>,
    overlays: &[(u128, u8, u32)],
) -> Result<TrieEvalResult, BddLimitError> {
    if overlays.is_empty() {
        return match trie_idx {
            Some(idx) => trie.eval_bdd(arena, idx, bit_pos, inherited),
            None => Ok(TrieEvalResult::Single(inherited, BddId::TRUE)),
        };
    }

    let mut effective = inherited;
    let (c0, c1) = if let Some(idx) = trie_idx {
        let raw_val = trie.nodes[idx].value;
        if raw_val != NO_VALUE {
            effective = Some(raw_val);
        }
        let [l, r] = trie.nodes[idx].children;
        (
            (l != NO_CHILD).then_some(l as usize),
            (r != NO_CHILD).then_some(r as usize),
        )
    } else {
        (None, None)
    };

    let rest = if overlays[0].1 == bit_pos {
        effective = Some(overlays[0].2);
        &overlays[1..]
    } else {
        overlays
    };

    if rest.is_empty() && c0.is_none() && c1.is_none() {
        return Ok(TrieEvalResult::Single(effective, BddId::TRUE));
    }

    let split =
        rest.partition_point(|&(bits, _, _)| !overlay_bit_is_set(bits, bit_pos, total_bits));
    let (left_ov, right_ov) = rest.split_at(split);

    let has_left = c0.is_some() || !left_ov.is_empty();
    let has_right = c1.is_some() || !right_ov.is_empty();
    let var = HeaderSpace::dst_ip_var(u16::from(bit_pos));

    if !has_left {
        let right = eval_bdd_with_overlay(
            trie,
            arena,
            c1,
            bit_pos + 1,
            total_bits,
            effective,
            right_ov,
        )?;
        return merge_single_side(arena, var, effective, right, true);
    }
    if !has_right {
        let left =
            eval_bdd_with_overlay(trie, arena, c0, bit_pos + 1, total_bits, effective, left_ov)?;
        return merge_single_side(arena, var, effective, left, false);
    }

    let left = eval_bdd_with_overlay(trie, arena, c0, bit_pos + 1, total_bits, effective, left_ov)?;
    let right = eval_bdd_with_overlay(
        trie,
        arena,
        c1,
        bit_pos + 1,
        total_bits,
        effective,
        right_ov,
    )?;

    if let (TrieEvalResult::Single(kl, bl), TrieEvalResult::Single(kr, br)) = (&left, &right) {
        if kl == kr {
            return Ok(TrieEvalResult::Single(*kl, arena.mk_above(var, *bl, *br)?));
        }
        let bdd_l = arena.mk_above(var, *bl, BddId::FALSE)?;
        let bdd_r = arena.mk_above(var, BddId::FALSE, *br)?;
        let ordered = if kl < kr {
            [(*kl, bdd_l), (*kr, bdd_r)]
        } else {
            [(*kr, bdd_r), (*kl, bdd_l)]
        };
        let merged = ordered.into_iter().filter(|(_, b)| !b.is_false()).collect();
        return Ok(TrieEvalResult::Multi(merged));
    }

    let mut single_l = [(None, BddId::FALSE); 1];
    let mut single_r = [(None, BddId::FALSE); 1];
    merge_eval_slices(
        arena,
        var,
        left.as_slice(&mut single_l),
        right.as_slice(&mut single_r),
    )
    .map(TrieEvalResult::Multi)
}

/// Compiles `trie` overlaid with `local_connected` and `local_ips` into a disjoint BDD
/// partition `(Vec<(FibAction, BddId)>, no_route)` in a single recursive walk with **zero**
/// [`PrefixTrie`] cloning and without touching lazy `OnceLock` caches.
#[allow(clippy::too_many_arguments)]
pub(super) fn compile_trie_bdd_partition_with_overlay<F: IpFamily>(
    trie: &PrefixTrie,
    local_connected: &[(F::IrPrefix, u32)],
    local_ips: &[F::Addr],
    local_offset: u32,
    accept_id: u32,
    bound_actions: &[CompactBoundAction],
    bound_offsets: &[(u32, u16)],
    local_bound_actions: &[CompactBoundAction],
    local_bound_offsets: &[(u32, u16)],
    binding: &FibDeviceBinding,
    arena: &mut BddArena,
) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
    let mut overlays: Vec<(u128, u8, u32)> =
        Vec::with_capacity(local_connected.len() + local_ips.len());
    for &(prefix, local_id) in local_connected {
        let bits = F::ir_prefix_to_bits(prefix);
        let plen = F::ir_prefix_len(prefix);
        overlays.push((
            F::prefix_bounds_u128(bits, plen).0,
            plen,
            local_offset + local_id,
        ));
    }
    for &ip in local_ips {
        overlays.push((
            F::prefix_bounds_u128(F::addr_to_bits(ip), F::BITS).0,
            F::BITS,
            accept_id,
        ));
    }
    if overlays.len() > 1 {
        // Stable sort preserves insertion order (`local_ips` after `local_connected`),
        // then deduplicate keeping the LAST entry for any identical `(bits, plen)`.
        overlays.sort_by_key(|&(bits, plen, _)| (bits, plen));
        let mut write = 0usize;
        for read in 0..overlays.len() {
            if write > 0
                && overlays[write - 1].0 == overlays[read].0
                && overlays[write - 1].1 == overlays[read].1
            {
                overlays[write - 1] = overlays[read];
            } else {
                overlays[write] = overlays[read];
                write += 1;
            }
        }
        overlays.truncate(write);
    }

    let root_eval = eval_bdd_with_overlay(trie, arena, Some(0), 0, F::BITS, None, &overlays)?;
    let mut no_route = BddId::FALSE;
    let mut scratch = [(None, BddId::FALSE); 1];
    let entries = root_eval.as_slice(&mut scratch);
    let mut by_compact: FxHashMap<CompactBoundAction, BddId> = FxHashMap::default();

    for &(opt_id, raw_bdd) in entries {
        let wrapped = arena.conj_var_above(VAR_IP_VERSION, F::IS_V6, raw_bdd)?;
        if let Some(set_id) = opt_id {
            for &action in lookup_bdd_compact_action_set(
                set_id,
                bound_actions,
                bound_offsets,
                local_bound_actions,
                local_bound_offsets,
            ) {
                if let Some(slot) = by_compact.get_mut(&action) {
                    *slot = arena.or(*slot, wrapped)?;
                } else {
                    by_compact.insert(action, wrapped);
                }
            }
        } else {
            no_route = wrapped;
        }
    }

    let mut by_action: BTreeMap<FibAction, BddId> = BTreeMap::new();
    for (compact, bdd) in by_compact {
        let concrete = binding.resolve_compact_action(compact);
        if let Some(slot) = by_action.get_mut(&concrete) {
            *slot = arena.or(*slot, bdd)?;
        } else {
            by_action.insert(concrete, bdd);
        }
    }

    Ok((by_action.into_iter().collect(), no_route))
}
