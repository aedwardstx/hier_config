//! Domain 3: Pure-Rust AS-Path Regex AST, Thompson NFA, Bounded Lazy Subset
//! `AsPathDfa`, and Shortest-Witness Product-DFA BFS Solver.
//!
//! Replaces heuristic regex digit-scraping (`I-06`) with an exact, `#![forbid(unsafe_code)]`
//! automaton pipeline over a finite symbolic ASN equivalence alphabet (`Σ_ASN`):
//!
//! 1. **Regex Parser & AST** supporting Cisco/EOS/Junos/POSIX BGP AS-path syntax
//!    (`_`, `^`, `$`, `.`, `\d`, `\s`, `\D`, `\S`, `[0-9]`, `[^...]`, `|`, `(...)`,
//!    `(?:...)`, `*`, `+`, `?`, `{m}`, `{m,}`, `{m,n}`, and non-greedy suffixes)
//!    without ever mistaking `{m,n}` quantifier bounds for ASN literals.
//! 2. **Thompson NFA & Zero-Dep `SmallBitSet([u64; 8])`** (`MAX_NFA_STATES = 512`)
//!    with exact start/end anchor semantics matching `hier_config_ir::matches_as_path_regex`.
//! 3. **Bounded Lazy Subset `AsPathDfa`** (`MAX_DFA_STATES_PER_REGEX = 2_048`)
//!    stepping whole ASNs over `Σ_ASN` (`MAX_ASN_ALPHABET = 64`), composing ordered
//!    `AsPathAccessList` `Permit`/`Deny` entries into one deterministic DFA, and
//!    negating in `O(|Q|)` via `accept_end` bit-flip.
//! 4. **Exact Transducer Preimage & Shortest-Witness Product-DFA BFS**
//!    (`MAX_PRODUCT_DFA_STATES = 16_384`, `MAX_SYMBOLIC_AS_PATH_LEN = 64`) solving
//!    arbitrary positive/negated regex intersections, length bounds, `Prepend`,
//!    `ReplaceAll`, `LastAs` (conditioned on empty vs. first input ASN),
//!    `RemovePrivateAs` (`all` / `replace_as`), and `AsOverride`.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::ops::RangeInclusive;

use hier_config_ir::{
    AUTO_AS_PLACEHOLDER, AclAction, AsExpr, AsPathAccessList, BgpSessionContext,
    DEFAULT_FALLBACK_LOCAL_AS, DEFAULT_FALLBACK_REMOTE_AS, NeutralConfig, RoutePolicyStatement,
    is_private_as, matches_as_path_regex,
};
use rustc_hash::{FxHashMap, FxHashSet};

use super::{BgpRouteConstraints, PolicyRefs};

// ---------------------------------------------------------------------------
// Hard Resource Caps & Sentinels
// ---------------------------------------------------------------------------

/// Maximum Thompson NFA states per compiled AS-path regex (`8 * 64 = 512`).
pub(crate) const MAX_NFA_STATES: usize = 512;

/// Maximum symbolic ASN equivalence representatives in `Σ_ASN`.
pub(crate) const MAX_ASN_ALPHABET: usize = 64;

/// Maximum deterministic ASN-step DFA states per regex or `AsPathAccessList`.
pub(crate) const MAX_DFA_STATES_PER_REGEX: usize = 2_048;

/// Maximum product-DFA states explored during shortest-witness BFS.
pub(crate) const MAX_PRODUCT_DFA_STATES: usize = 16_384;

/// Maximum AS-path hop length explored by symbolic BFS (with length clamping
/// for cycle detection when `max_len > 64`).
pub(crate) const MAX_SYMBOLIC_AS_PATH_LEN: usize = 64;

/// RFC 6996 16-bit private AS sentinel.
const PRIVATE_AS_SENTINEL_16: u32 = 64_512;
/// RFC 6996 32-bit private AS sentinel.
const PRIVATE_AS_SENTINEL_32: u32 = 4_200_000_000;
/// RFC 5398 public documentation AS sentinels.
const PUBLIC_AS_SENTINEL_1: u32 = 64_496;
const PUBLIC_AS_SENTINEL_2: u32 = 64_497;

/// Maximum concrete witnesses synthesized from a single digit character-class run.
const MAX_WITNESSES_PER_CLASS_RUN: usize = 8;

/// Error returned when an AS-path regex is malformed or exceeds automaton caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AsPathAutomatonError {
    /// Syntactically invalid AS-path regular expression.
    InvalidRegex(String),
    /// NFA, DFA, or product-DFA budget exceeded on an adversarial/complex regex.
    AutomatonBudgetExceeded {
        /// Which automaton resource hit its cap (`"nfa_states"`, `"dfa_states"`,
        /// or `"product_dfa_states"`).
        kind: &'static str,
        /// Configured hard upper bound.
        limit: usize,
    },
}

impl fmt::Display for AsPathAutomatonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRegex(msg) => write!(f, "invalid AS-path regex: {msg}"),
            Self::AutomatonBudgetExceeded { kind, limit } => {
                write!(f, "AS-path automaton budget exceeded: {kind} > {limit}")
            }
        }
    }
}

impl std::error::Error for AsPathAutomatonError {}

// ---------------------------------------------------------------------------
// Public Crate-Internal Domain Types (Preserved + Extended)
// ---------------------------------------------------------------------------

/// Symbolic AS-path mutation operation in a route-policy or BGP peer pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum AsPathOp {
    /// Prepends one or more AS expressions to the front of the AS path.
    Prepend(Vec<AsExpr>),
    /// Replaces every ASN in the AS path with the resolved AS expression.
    ReplaceAll(AsExpr),
    /// BGP outbound `remove-private-as [all] [replace-as]`.
    #[allow(dead_code)]
    RemovePrivateAs {
        /// When `true`, strips/replaces private ASNs even when public ASNs are present.
        /// When `false`, only applies if every ASN in the current path is private.
        all: bool,
        /// When `Some(rep)`, replaces private ASNs with `rep` instead of removing them.
        replace_as: Option<u32>,
        /// Optional peer ASN to retain when stripping (FRR/Cisco loop-detection safeguard).
        retain_peer_as: Option<u32>,
    },
    /// BGP outbound `as-override`: replaces occurrences of `peer_as` with `local_as`.
    #[allow(dead_code)]
    AsOverride {
        /// Remote peer ASN to override.
        peer_as: u32,
        /// Replacement local ASN.
        local_as: u32,
    },
}

/// Symbolic AS-path guard accumulated along a policy execution path.
#[derive(Debug, Clone)]
pub(crate) struct AsPathGuard {
    pub(crate) ops_before: Vec<AsPathOp>,
    pub(crate) session: BgpSessionContext,
    pub(crate) match_as_path_lists: Vec<String>,
    pub(crate) match_as_path_regex: Option<String>,
    pub(crate) match_not_as_path_regex: Option<String>,
    pub(crate) match_as_path_length_ge: Option<u32>,
    pub(crate) match_as_path_length_le: Option<u32>,
    pub(crate) expected: bool,
}

/// Explicit output AS-path constraint specification for exact transducer solving.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct OutputAsPathSpec<'a> {
    pub(crate) ops_final: &'a [AsPathOp],
    pub(crate) session: BgpSessionContext,
    pub(crate) regex: Option<&'a str>,
    pub(crate) length: Option<&'a RangeInclusive<u32>>,
    pub(crate) prefix: Option<&'a [u32]>,
    pub(crate) negated: bool,
}

/// Applies `ops` sequentially to `initial` under `session`.
pub(crate) fn apply_as_path_ops(
    initial: &[u32],
    ops: &[AsPathOp],
    session: BgpSessionContext,
) -> Vec<u32> {
    let mut current = initial.to_vec();
    for op in ops {
        match op {
            AsPathOp::ReplaceAll(expr) => {
                if let Some(asn) = session.resolve_as(
                    *expr,
                    &current,
                    DEFAULT_FALLBACK_LOCAL_AS,
                    DEFAULT_FALLBACK_REMOTE_AS,
                ) {
                    current.fill(asn);
                }
            }
            AsPathOp::Prepend(exprs) => {
                let mut next = Vec::with_capacity(exprs.len() + current.len());
                for expr in exprs {
                    if let Some(asn) = session.resolve_as(
                        *expr,
                        &current,
                        DEFAULT_FALLBACK_LOCAL_AS,
                        DEFAULT_FALLBACK_REMOTE_AS,
                    ) {
                        next.push(asn);
                    }
                }
                next.extend_from_slice(&current);
                current = next;
            }
            AsPathOp::RemovePrivateAs {
                all,
                replace_as,
                retain_peer_as,
            } => {
                let all_private = !current.is_empty() && current.iter().all(|&a| is_private_as(a));
                if *all || all_private {
                    if let Some(rep) = *replace_as {
                        for asn in &mut current {
                            if is_private_as(*asn) {
                                *asn = rep;
                            }
                        }
                    } else {
                        current.retain(|&asn| {
                            !is_private_as(asn) || retain_peer_as.is_some_and(|p| asn == p)
                        });
                    }
                }
            }
            AsPathOp::AsOverride { peer_as, local_as } => {
                for asn in &mut current {
                    if *asn == *peer_as {
                        *asn = *local_as;
                    }
                }
            }
        }
    }
    current
}

/// Computes `(min_added, max_added)` length delta contributed by `ops` when
/// applied to an input AS path, accounting for `LastAs` (which is a no-op on
/// an empty AS path).
pub(crate) fn as_path_ops_added_len_bounds(ops: &[AsPathOp]) -> (usize, usize) {
    let mut min_add = 0usize;
    let mut max_add = 0usize;
    let mut guaranteed_non_empty = false;
    for op in ops {
        match op {
            AsPathOp::Prepend(exprs) => {
                let mut stmt_non_last = 0usize;
                let mut stmt_last = 0usize;
                for expr in exprs {
                    if matches!(expr, AsExpr::LastAs) {
                        stmt_last += 1;
                    } else {
                        stmt_non_last += 1;
                    }
                }
                min_add = min_add.saturating_add(stmt_non_last);
                if guaranteed_non_empty {
                    min_add = min_add.saturating_add(stmt_last);
                }
                max_add = max_add.saturating_add(stmt_non_last + stmt_last);
                if stmt_non_last > 0 {
                    guaranteed_non_empty = true;
                }
            }
            AsPathOp::RemovePrivateAs {
                replace_as: None, ..
            } => {
                // Stripping can remove previously prepended private ASNs.
                min_add = 0;
                guaranteed_non_empty = false;
            }
            AsPathOp::ReplaceAll(_)
            | AsPathOp::RemovePrivateAs {
                replace_as: Some(_),
                ..
            }
            | AsPathOp::AsOverride { .. } => {}
        }
    }
    (min_add, max_add)
}

fn ops_contain_stripping(ops: &[AsPathOp]) -> bool {
    ops.iter().any(|op| {
        matches!(
            op,
            AsPathOp::RemovePrivateAs {
                replace_as: None,
                ..
            }
        )
    })
}

/// Resolves the deterministic leading prefix produced by `ops` on an empty input.
pub(crate) fn resolved_literal_prepend_prefix(
    ops: &[AsPathOp],
    session: BgpSessionContext,
) -> Vec<u32> {
    apply_as_path_ops(&[], ops, session)
}

/// Collects AS-path regexes and AST-extracted ASN literals/witnesses referenced by `stmt`.
pub(crate) fn collect_as_path_refs(
    config: &NeutralConfig,
    stmt: &RoutePolicyStatement,
    refs: &mut PolicyRefs,
) {
    for ap_name in &stmt.match_as_path_lists {
        if let Some(ap) = config.policy.as_path_lists.get(ap_name) {
            for entry in &ap.entries {
                refs.regex_patterns.push(entry.regex.clone());
                extract_asns_from_regex(&entry.regex, &mut refs.as_numbers);
            }
        }
    }
    if let Some(re) = &stmt.match_as_path_regex {
        refs.regex_patterns.push(re.clone());
        extract_asns_from_regex(re, &mut refs.as_numbers);
    }
    if let Some(re) = &stmt.match_not_as_path_regex {
        refs.regex_patterns.push(re.clone());
        extract_asns_from_regex(re, &mut refs.as_numbers);
    }
    for &asn in &stmt.set_as_path_prepend {
        if asn != AUTO_AS_PLACEHOLDER {
            refs.as_numbers.insert(asn);
        }
    }
    if let Some(asn) = stmt.set_as_path_replace_all
        && asn != AUTO_AS_PLACEHOLDER
    {
        refs.as_numbers.insert(asn);
    }
}

fn extract_asns_from_regex(pattern: &str, out: &mut BTreeSet<u32>) {
    if let Ok(ast) = parse_as_path_regex(pattern) {
        let mut class_witnesses = BTreeSet::new();
        extract_asns_from_ast(&ast, out, &mut class_witnesses);
        out.extend(class_witnesses);
    }
}

// ---------------------------------------------------------------------------
// Zero-Dep Inline SmallBitSet ([u64; 8] = 512 bits)
// ---------------------------------------------------------------------------

/// Inline 512-bit set covering `MAX_NFA_STATES = 512` with zero heap allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) struct SmallBitSet([u64; 8]);

impl SmallBitSet {
    pub(crate) const EMPTY: Self = Self([0; 8]);

    #[inline]
    pub(crate) fn insert(&mut self, bit: usize) {
        debug_assert!(bit < MAX_NFA_STATES);
        self.0[bit >> 6] |= 1u64 << (bit & 63);
    }

    #[inline]
    pub(crate) const fn contains(&self, bit: usize) -> bool {
        if bit >= MAX_NFA_STATES {
            return false;
        }
        (self.0[bit >> 6] & (1u64 << (bit & 63))) != 0
    }

    #[inline]
    pub(crate) const fn is_empty(&self) -> bool {
        (self.0[0]
            | self.0[1]
            | self.0[2]
            | self.0[3]
            | self.0[4]
            | self.0[5]
            | self.0[6]
            | self.0[7])
            == 0
    }

    #[inline]
    pub(crate) const fn iter_ones(&self) -> SmallBitSetIter {
        SmallBitSetIter {
            words: self.0,
            word_idx: 0,
        }
    }
}

pub(crate) struct SmallBitSetIter {
    words: [u64; 8],
    word_idx: usize,
}

impl Iterator for SmallBitSetIter {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while self.word_idx < 8 {
            let w = self.words[self.word_idx];
            if w != 0 {
                let tz = w.trailing_zeros() as usize;
                self.words[self.word_idx] = w & (w - 1);
                return Some((self.word_idx << 6) | tz);
            }
            self.word_idx += 1;
        }
        None
    }
}

// ---------------------------------------------------------------------------
// 11-Character AS-Path Alphabet Mask ('0'..='9' + ' ')
// ---------------------------------------------------------------------------

/// Bitmask over the 11 characters that can appear in `format_as_path(as_path)`:
/// bits `0..=9` = ASCII `'0'..='9'`, bit `10` = ASCII `' '`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CharMask(u16);

impl CharMask {
    const EMPTY: Self = Self(0);
    const DIGITS: Self = Self(0x03FF);
    const SPACE: Self = Self(1 << 10);
    const ANY: Self = Self(0x07FF);

    #[inline]
    const fn from_char(ch: char) -> Self {
        match ch {
            '0'..='9' => Self(1 << ((ch as u32) - ('0' as u32))),
            ' ' => Self::SPACE,
            _ => Self::EMPTY,
        }
    }

    #[inline]
    const fn from_range(lo: char, hi: char) -> Self {
        if lo > hi {
            return Self::EMPTY;
        }
        let mut mask = 0u16;
        let mut d = 0u32;
        while d < 10 {
            let ch = char::from_u32(('0' as u32) + d);
            if let Some(c) = ch
                && c >= lo
                && c <= hi
            {
                mask |= 1 << d;
            }
            d += 1;
        }
        if ' ' >= lo && ' ' <= hi {
            mask |= Self::SPACE.0;
        }
        Self(mask)
    }

    #[inline]
    const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    const fn complement(self) -> Self {
        Self((!self.0) & Self::ANY.0)
    }

    #[inline]
    const fn matches_ascii(self, byte: u8) -> bool {
        let bit = match byte {
            b'0'..=b'9' => 1u16 << (byte - b'0'),
            b' ' => Self::SPACE.0,
            _ => return false,
        };
        (self.0 & bit) != 0
    }

    #[inline]
    const fn digit_bits(self) -> u16 {
        self.0 & Self::DIGITS.0
    }

    #[inline]
    const fn single_digit(self) -> Option<u8> {
        let d = self.digit_bits();
        if self.0 == d && d.is_power_of_two() {
            #[allow(clippy::cast_possible_truncation)]
            Some(d.trailing_zeros() as u8)
        } else {
            None
        }
    }

    #[inline]
    const fn is_digit_witness_class(self) -> bool {
        let d = self.digit_bits();
        d != 0 && (self.0 == d || d != Self::DIGITS.0)
    }
}

// ---------------------------------------------------------------------------
// BGP AS-Path Regex AST & Recursive-Descent Parser
// ---------------------------------------------------------------------------

/// Parsed BGP AS-path regular expression AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RegexAst {
    Empty,
    Char(CharMask),
    StartAnchor,
    EndAnchor,
    Concat(Vec<Self>),
    Alt(Vec<Self>),
    Repeat {
        node: Box<Self>,
        min: u32,
        max: Option<u32>,
    },
}

/// Translates Cisco/EOS `_` delimiter tokens into `(?:^| |$)` identically to
/// `hier_config_ir::routing::translate_as_path_regex`.
fn translate_underscore(pattern: &str) -> String {
    if !pattern.contains('_') {
        return pattern.to_string();
    }
    let mut out = String::with_capacity(pattern.len() + 16);
    for ch in pattern.chars() {
        if ch == '_' {
            out.push_str("(?:^| |$)");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parses a Cisco/EOS/Junos/POSIX BGP AS-path regular expression into a [`RegexAst`].
pub(crate) fn parse_as_path_regex(pattern: &str) -> Result<RegexAst, AsPathAutomatonError> {
    let translated = translate_underscore(pattern);
    let chars: Vec<char> = translated.chars().collect();
    let mut parser = RegexParser {
        chars: &chars,
        pos: 0,
    };
    let ast = parser.parse_expr()?;
    if parser.pos < parser.chars.len() {
        return Err(AsPathAutomatonError::InvalidRegex(format!(
            "unexpected trailing character '{}' at position {}",
            parser.chars[parser.pos], parser.pos
        )));
    }
    Ok(ast)
}

struct RegexParser<'a> {
    chars: &'a [char],
    pos: usize,
}

impl RegexParser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_expr(&mut self) -> Result<RegexAst, AsPathAutomatonError> {
        let mut branches = vec![self.parse_branch()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_branch()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(RegexAst::Empty))
        } else {
            Ok(RegexAst::Alt(branches))
        }
    }

    fn parse_branch(&mut self) -> Result<RegexAst, AsPathAutomatonError> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            items.push(self.parse_piece()?);
        }
        match items.len() {
            0 => Ok(RegexAst::Empty),
            1 => Ok(items.pop().unwrap_or(RegexAst::Empty)),
            _ => Ok(RegexAst::Concat(items)),
        }
    }

    fn parse_piece(&mut self) -> Result<RegexAst, AsPathAutomatonError> {
        let mut node = self.parse_atom()?;
        while let Some(ch) = self.peek() {
            match ch {
                '*' => {
                    self.pos += 1;
                    self.consume_optional_lazy();
                    node = RegexAst::Repeat {
                        node: Box::new(node),
                        min: 0,
                        max: None,
                    };
                }
                '+' => {
                    self.pos += 1;
                    self.consume_optional_lazy();
                    node = RegexAst::Repeat {
                        node: Box::new(node),
                        min: 1,
                        max: None,
                    };
                }
                '?' => {
                    self.pos += 1;
                    self.consume_optional_lazy();
                    node = RegexAst::Repeat {
                        node: Box::new(node),
                        min: 0,
                        max: Some(1),
                    };
                }
                '{' => {
                    if let Some((min, max)) = self.try_parse_brace_quantifier()? {
                        self.consume_optional_lazy();
                        node = RegexAst::Repeat {
                            node: Box::new(node),
                            min,
                            max,
                        };
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        Ok(node)
    }

    fn consume_optional_lazy(&mut self) {
        if self.peek() == Some('?') {
            self.pos += 1;
        }
    }

    fn try_parse_brace_quantifier(
        &mut self,
    ) -> Result<Option<(u32, Option<u32>)>, AsPathAutomatonError> {
        let saved = self.pos;
        if self.next_char() != Some('{') {
            self.pos = saved;
            return Ok(None);
        }
        let Some(min) = self.parse_uint() else {
            self.pos = saved;
            return Ok(None);
        };
        match self.peek() {
            Some('}') => {
                self.pos += 1;
                Ok(Some((min, Some(min))))
            }
            Some(',') => {
                self.pos += 1;
                if self.peek() == Some('}') {
                    self.pos += 1;
                    Ok(Some((min, None)))
                } else if let Some(max) = self.parse_uint() {
                    if self.peek() == Some('}') {
                        self.pos += 1;
                        if max < min {
                            return Err(AsPathAutomatonError::InvalidRegex(format!(
                                "quantifier max {max} < min {min}"
                            )));
                        }
                        Ok(Some((min, Some(max))))
                    } else {
                        self.pos = saved;
                        Ok(None)
                    }
                } else {
                    self.pos = saved;
                    Ok(None)
                }
            }
            _ => {
                self.pos = saved;
                Ok(None)
            }
        }
    }

    fn parse_uint(&mut self) -> Option<u32> {
        let start = self.pos;
        let mut val = 0u32;
        while let Some(ch) = self.peek() {
            if let Some(d) = ch.to_digit(10) {
                val = val.saturating_mul(10).saturating_add(d);
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start { None } else { Some(val) }
    }

    fn parse_atom(&mut self) -> Result<RegexAst, AsPathAutomatonError> {
        let Some(ch) = self.next_char() else {
            return Err(AsPathAutomatonError::InvalidRegex(
                "unexpected end of pattern".to_string(),
            ));
        };
        match ch {
            '^' => Ok(RegexAst::StartAnchor),
            '$' => Ok(RegexAst::EndAnchor),
            '.' => Ok(RegexAst::Char(CharMask::ANY)),
            '*' | '+' | '?' => Err(AsPathAutomatonError::InvalidRegex(format!(
                "dangling quantifier '{ch}'"
            ))),
            '(' => {
                // Support `(?:...)` non-capturing groups and `(?i:...)` flag groups.
                if self.peek() == Some('?') {
                    self.pos += 1;
                    while let Some(fc) = self.peek() {
                        if fc == ':' {
                            self.pos += 1;
                            break;
                        }
                        if fc == ')' {
                            // Inline flag like `(?i)` — matches empty.
                            self.pos += 1;
                            return Ok(RegexAst::Empty);
                        }
                        self.pos += 1;
                    }
                }
                let inner = self.parse_expr()?;
                if self.next_char() != Some(')') {
                    return Err(AsPathAutomatonError::InvalidRegex(
                        "unclosed '(' group".to_string(),
                    ));
                }
                Ok(inner)
            }
            '[' => self.parse_char_class(),
            '\\' => self.parse_escape_atom(),
            other => Ok(RegexAst::Char(CharMask::from_char(other))),
        }
    }

    fn parse_escape_atom(&mut self) -> Result<RegexAst, AsPathAutomatonError> {
        let Some(ch) = self.next_char() else {
            return Err(AsPathAutomatonError::InvalidRegex(
                "trailing backslash".to_string(),
            ));
        };
        let mask = match ch {
            'd' | 'S' | 'w' => CharMask::DIGITS,
            'D' | 's' | 'W' => CharMask::SPACE,
            't' | 'n' | 'r' => CharMask::EMPTY,
            other => CharMask::from_char(other),
        };
        Ok(RegexAst::Char(mask))
    }

    fn parse_char_class(&mut self) -> Result<RegexAst, AsPathAutomatonError> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut mask = CharMask::EMPTY;
        let mut first = true;
        loop {
            let Some(ch) = self.next_char() else {
                return Err(AsPathAutomatonError::InvalidRegex(
                    "unclosed '[' character class".to_string(),
                ));
            };
            if ch == ']' && !first {
                break;
            }
            first = false;
            if ch == '\\' {
                let Some(esc) = self.next_char() else {
                    return Err(AsPathAutomatonError::InvalidRegex(
                        "trailing backslash in character class".to_string(),
                    ));
                };
                let esc_mask = match esc {
                    'd' | 'S' | 'w' => CharMask::DIGITS,
                    'D' | 's' | 'W' => CharMask::SPACE,
                    't' | 'n' | 'r' => CharMask::EMPTY,
                    other => CharMask::from_char(other),
                };
                mask = mask.union(esc_mask);
                continue;
            }
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&c| c != ']') {
                self.pos += 1; // consume '-'
                let Some(hi_raw) = self.next_char() else {
                    return Err(AsPathAutomatonError::InvalidRegex(
                        "unclosed '[' character class range".to_string(),
                    ));
                };
                let hi = if hi_raw == '\\' {
                    self.next_char().ok_or_else(|| {
                        AsPathAutomatonError::InvalidRegex(
                            "trailing backslash in range".to_string(),
                        )
                    })?
                } else {
                    hi_raw
                };
                if hi < ch {
                    return Err(AsPathAutomatonError::InvalidRegex(format!(
                        "character class range '{ch}-{hi}' out of order"
                    )));
                }
                mask = mask.union(CharMask::from_range(ch, hi));
            } else {
                mask = mask.union(CharMask::from_char(ch));
            }
        }
        if negated {
            mask = mask.complement();
        }
        Ok(RegexAst::Char(mask))
    }
}

// ---------------------------------------------------------------------------
// AST-Based ASN Literal & Digit Character-Class Witness Extraction
// ---------------------------------------------------------------------------

/// Extracts exact literal ASNs and concrete `u32` witnesses for digit character-class
/// sequences (e.g. `6500[1-3]` -> `65001, 65002, 65003`) from `ast`.
///
/// Quantifier bounds `{m,n}` live in `RegexAst::Repeat { min, max }` and are
/// never treated as ASN literals.
pub(crate) fn extract_asns_from_ast(
    ast: &RegexAst,
    literals: &mut BTreeSet<u32>,
    class_witnesses: &mut BTreeSet<u32>,
) {
    match ast {
        RegexAst::Empty | RegexAst::StartAnchor | RegexAst::EndAnchor => {}
        RegexAst::Char(mask) => {
            if let Some(d) = mask.single_digit() {
                literals.insert(u32::from(d));
            } else if mask.is_digit_witness_class() {
                for d in 0u8..10 {
                    if (mask.digit_bits() & (1 << d)) != 0 {
                        class_witnesses.insert(u32::from(d));
                    }
                }
            }
        }
        RegexAst::Alt(branches) => {
            for b in branches {
                extract_asns_from_ast(b, literals, class_witnesses);
            }
        }
        RegexAst::Repeat { node, min, max } => {
            // If this is a standalone digit-only repeat like `[0-9]{5}` or `\d+`,
            // synthesize concrete witnesses for it; otherwise recurse into `node`.
            if let Some((strings, pure_literal)) =
                expand_digit_node(ast, MAX_WITNESSES_PER_CLASS_RUN)
            {
                record_digit_strings(&strings, pure_literal, literals, class_witnesses);
            } else {
                let _ = (min, max);
                extract_asns_from_ast(node, literals, class_witnesses);
            }
        }
        RegexAst::Concat(items) => {
            let mut i = 0;
            while i < items.len() {
                if is_digit_bearing_atom(&items[i]) {
                    let start = i;
                    while i < items.len() && is_digit_bearing_atom(&items[i]) {
                        i += 1;
                    }
                    let (strings, pure_literal) =
                        expand_digit_concat(&items[start..i], MAX_WITNESSES_PER_CLASS_RUN);
                    record_digit_strings(&strings, pure_literal, literals, class_witnesses);
                } else {
                    extract_asns_from_ast(&items[i], literals, class_witnesses);
                    i += 1;
                }
            }
        }
    }
}

fn is_digit_bearing_atom(node: &RegexAst) -> bool {
    match node {
        RegexAst::Char(m) => m.is_digit_witness_class(),
        RegexAst::Alt(branches) => {
            !branches.is_empty()
                && branches.iter().all(|b| match b {
                    RegexAst::Empty => true,
                    RegexAst::Concat(items) => items.iter().all(is_digit_bearing_atom),
                    other => is_digit_bearing_atom(other),
                })
        }
        RegexAst::Concat(items) => !items.is_empty() && items.iter().all(is_digit_bearing_atom),
        RegexAst::Repeat { node, .. } => is_digit_bearing_atom(node),
        RegexAst::Empty | RegexAst::StartAnchor | RegexAst::EndAnchor => false,
    }
}

fn expand_digit_concat(items: &[RegexAst], cap: usize) -> (Vec<String>, bool) {
    let mut acc = vec![String::new()];
    let mut pure_literal = true;
    for item in items {
        let Some((parts, item_pure)) = expand_digit_node(item, cap) else {
            return (Vec::new(), false);
        };
        if !item_pure {
            pure_literal = false;
        }
        let mut next = Vec::new();
        'outer: for prefix in &acc {
            for part in &parts {
                if prefix.len() + part.len() <= 10 {
                    let mut combined = String::with_capacity(prefix.len() + part.len());
                    combined.push_str(prefix);
                    combined.push_str(part);
                    next.push(combined);
                    if next.len() >= cap {
                        break 'outer;
                    }
                }
            }
        }
        acc = next;
        if acc.is_empty() {
            break;
        }
    }
    (acc, pure_literal)
}

fn expand_digit_alt(branches: &[RegexAst], cap: usize) -> Option<(Vec<String>, bool)> {
    let mut out = Vec::new();
    let mut all_pure = true;
    for b in branches {
        let (v, pure) = expand_digit_node(b, cap)?;
        if !pure {
            all_pure = false;
        }
        for s in v {
            if !out.contains(&s) {
                out.push(s);
                if out.len() >= cap {
                    return Some((out, all_pure && branches.len() == 1));
                }
            }
        }
    }
    Some((out, all_pure && branches.len() == 1))
}

fn expand_digit_repeat(
    node: &RegexAst,
    min: u32,
    max: Option<u32>,
    cap: usize,
) -> Option<(Vec<String>, bool)> {
    let (base, base_pure) = expand_digit_node(node, cap)?;
    let lo = min.min(10) as usize;
    let hi = max.map_or_else(|| (lo + 1).min(5), |m| (m as usize).min(10));
    let mut out = Vec::new();
    let is_exact_single = base_pure && base.len() == 1 && max == Some(min);
    for count in lo..=hi {
        if count == 0 {
            out.push(String::new());
            continue;
        }
        let sample_limit = if count == 1 { cap } else { 2.min(base.len()) };
        for sample in base.iter().take(sample_limit) {
            if sample.len().saturating_mul(count) <= 10 {
                let s = sample.repeat(count);
                if !out.contains(&s) {
                    out.push(s);
                    if out.len() >= cap {
                        return Some((out, is_exact_single));
                    }
                }
            }
        }
    }
    Some((out, is_exact_single))
}

fn expand_digit_node(node: &RegexAst, cap: usize) -> Option<(Vec<String>, bool)> {
    match node {
        RegexAst::Empty => Some((vec![String::new()], true)),
        RegexAst::Char(m) => {
            if let Some(d) = m.single_digit() {
                Some((vec![char::from(b'0' + d).to_string()], true))
            } else if m.is_digit_witness_class() {
                let out: Vec<String> = (0u8..10)
                    .filter(|&d| (m.digit_bits() & (1 << d)) != 0)
                    .take(cap)
                    .map(|d| char::from(b'0' + d).to_string())
                    .collect();
                Some((out, false))
            } else {
                None
            }
        }
        RegexAst::Concat(items) => {
            let (v, pure) = expand_digit_concat(items, cap);
            if v.is_empty() { None } else { Some((v, pure)) }
        }
        RegexAst::Alt(branches) => expand_digit_alt(branches, cap),
        RegexAst::Repeat { node, min, max } => expand_digit_repeat(node, *min, *max, cap),
        RegexAst::StartAnchor | RegexAst::EndAnchor => None,
    }
}

fn record_digit_strings(
    strings: &[String],
    pure_literal: bool,
    literals: &mut BTreeSet<u32>,
    class_witnesses: &mut BTreeSet<u32>,
) {
    for s in strings {
        if s.is_empty() {
            continue;
        }
        // Reject leading zeros on multi-digit numbers (canonical ASNs have no leading zeros).
        if s.len() > 1 && s.starts_with('0') {
            continue;
        }
        if let Ok(asn) = s.parse::<u32>() {
            if pure_literal {
                literals.insert(asn);
            } else {
                class_witnesses.insert(asn);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Thompson NFA Compiler & Simulator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum NfaTransition {
    Eps(u16),
    Split(u16, u16),
    StartAnchor(u16),
    EndAnchor(u16),
    Char(CharMask, u16),
    Accept,
}

/// Thompson NFA compiled from a BGP AS-path [`RegexAst`] (unanchored `.* (ast) .*`).
#[derive(Debug, Clone)]
pub(crate) struct ThompsonNfa {
    states: Vec<NfaTransition>,
    start: u16,
    accept: u16,
}

struct NfaBuilder {
    states: Vec<NfaTransition>,
}

impl NfaBuilder {
    fn alloc(&mut self, tr: NfaTransition) -> Result<u16, AsPathAutomatonError> {
        if self.states.len() >= MAX_NFA_STATES {
            return Err(AsPathAutomatonError::AutomatonBudgetExceeded {
                kind: "nfa_states",
                limit: MAX_NFA_STATES,
            });
        }
        let id = u16::try_from(self.states.len()).map_err(|_| {
            AsPathAutomatonError::AutomatonBudgetExceeded {
                kind: "nfa_states",
                limit: MAX_NFA_STATES,
            }
        })?;
        self.states.push(tr);
        Ok(id)
    }

    fn build(&mut self, ast: &RegexAst) -> Result<(u16, u16), AsPathAutomatonError> {
        match ast {
            RegexAst::Empty => {
                let s = self.alloc(NfaTransition::Accept)?;
                Ok((s, s))
            }
            RegexAst::Char(mask) => {
                let end = self.alloc(NfaTransition::Accept)?;
                let start = self.alloc(NfaTransition::Char(*mask, end))?;
                Ok((start, end))
            }
            RegexAst::StartAnchor => {
                let end = self.alloc(NfaTransition::Accept)?;
                let start = self.alloc(NfaTransition::StartAnchor(end))?;
                Ok((start, end))
            }
            RegexAst::EndAnchor => {
                let end = self.alloc(NfaTransition::Accept)?;
                let start = self.alloc(NfaTransition::EndAnchor(end))?;
                Ok((start, end))
            }
            RegexAst::Concat(items) => {
                if items.is_empty() {
                    return self.build(&RegexAst::Empty);
                }
                let (first_s, mut prev_e) = self.build(&items[0])?;
                for item in &items[1..] {
                    let (s, e) = self.build(item)?;
                    self.states[prev_e as usize] = NfaTransition::Eps(s);
                    prev_e = e;
                }
                Ok((first_s, prev_e))
            }
            RegexAst::Alt(branches) => {
                if branches.is_empty() {
                    return self.build(&RegexAst::Empty);
                }
                if branches.len() == 1 {
                    return self.build(&branches[0]);
                }
                let end = self.alloc(NfaTransition::Accept)?;
                let mut frags = Vec::with_capacity(branches.len());
                for b in branches {
                    let (bs, be) = self.build(b)?;
                    self.states[be as usize] = NfaTransition::Eps(end);
                    frags.push(bs);
                }
                // Chain splits right-to-left.
                let mut cur = frags.pop().unwrap_or(end);
                while let Some(prev) = frags.pop() {
                    cur = self.alloc(NfaTransition::Split(prev, cur))?;
                }
                Ok((cur, end))
            }
            RegexAst::Repeat { node, min, max } => {
                let max_cap = u32::try_from(MAX_NFA_STATES).unwrap_or(u32::MAX);
                if *min > max_cap || max.is_some_and(|m| m > max_cap) {
                    return Err(AsPathAutomatonError::AutomatonBudgetExceeded {
                        kind: "nfa_states",
                        limit: MAX_NFA_STATES,
                    });
                }
                let mut head: Option<(u16, u16)> = None;
                let append =
                    |builder: &mut Self, acc: &mut Option<(u16, u16)>, frag: (u16, u16)| {
                        if let Some((_, prev_e)) = acc {
                            builder.states[*prev_e as usize] = NfaTransition::Eps(frag.0);
                            *prev_e = frag.1;
                        } else {
                            *acc = Some(frag);
                        }
                    };
                for _ in 0..*min {
                    let frag = self.build(node)?;
                    append(self, &mut head, frag);
                }
                match max {
                    None => {
                        let (ns, ne) = self.build(node)?;
                        let end = self.alloc(NfaTransition::Accept)?;
                        let split = self.alloc(NfaTransition::Split(ns, end))?;
                        self.states[ne as usize] = NfaTransition::Eps(split);
                        append(self, &mut head, (split, end));
                    }
                    Some(m) => {
                        for _ in *min..*m {
                            let (ns, ne) = self.build(node)?;
                            let end = self.alloc(NfaTransition::Accept)?;
                            let split = self.alloc(NfaTransition::Split(ns, end))?;
                            self.states[ne as usize] = NfaTransition::Eps(end);
                            append(self, &mut head, (split, end));
                        }
                    }
                }
                if let Some(frag) = head {
                    Ok(frag)
                } else {
                    self.build(&RegexAst::Empty)
                }
            }
        }
    }
}

/// Compiles a BGP AS-path regex string into an unanchored [`ThompsonNfa`].
pub(crate) fn compile_nfa(pattern: &str) -> Result<ThompsonNfa, AsPathAutomatonError> {
    let user_ast = parse_as_path_regex(pattern)?;
    let any_star = RegexAst::Repeat {
        node: Box::new(RegexAst::Char(CharMask::ANY)),
        min: 0,
        max: None,
    };
    let wrapped = RegexAst::Concat(vec![any_star.clone(), user_ast, any_star]);
    let mut builder = NfaBuilder {
        states: Vec::with_capacity(64),
    };
    let (start, accept) = builder.build(&wrapped)?;
    builder.states[accept as usize] = NfaTransition::Accept;
    Ok(ThompsonNfa {
        states: builder.states,
        start,
        accept,
    })
}

impl ThompsonNfa {
    fn eps_closure(&self, seeds: SmallBitSet, at_start: bool, at_end: bool) -> SmallBitSet {
        let mut visited = seeds;
        let mut stack = [0u16; MAX_NFA_STATES];
        let mut top = 0usize;
        for s in seeds.iter_ones() {
            stack[top] = u16::try_from(s).unwrap_or(0);
            top += 1;
        }
        while top > 0 {
            top -= 1;
            let s = stack[top] as usize;
            match self.states[s] {
                NfaTransition::Eps(n) => {
                    let ni = n as usize;
                    if !visited.contains(ni) {
                        visited.insert(ni);
                        stack[top] = n;
                        top += 1;
                    }
                }
                NfaTransition::Split(a, b) => {
                    let ai = a as usize;
                    if !visited.contains(ai) {
                        visited.insert(ai);
                        stack[top] = a;
                        top += 1;
                    }
                    let bi = b as usize;
                    if !visited.contains(bi) {
                        visited.insert(bi);
                        stack[top] = b;
                        top += 1;
                    }
                }
                NfaTransition::StartAnchor(n) if at_start => {
                    let ni = n as usize;
                    if !visited.contains(ni) {
                        visited.insert(ni);
                        stack[top] = n;
                        top += 1;
                    }
                }
                NfaTransition::EndAnchor(n) if at_end => {
                    let ni = n as usize;
                    if !visited.contains(ni) {
                        visited.insert(ni);
                        stack[top] = n;
                        top += 1;
                    }
                }
                NfaTransition::StartAnchor(_)
                | NfaTransition::EndAnchor(_)
                | NfaTransition::Char(..)
                | NfaTransition::Accept => {}
            }
        }
        visited
    }

    fn step_byte(&self, states: SmallBitSet, byte: u8) -> SmallBitSet {
        let mut next = SmallBitSet::EMPTY;
        for s in states.iter_ones() {
            if let NfaTransition::Char(mask, dst) = self.states[s]
                && mask.matches_ascii(byte)
            {
                next.insert(dst as usize);
            }
        }
        if next.is_empty() {
            return next;
        }
        self.eps_closure(next, false, false)
    }

    fn step_asn(&self, mut states: SmallBitSet, asn: u32, leading_space: bool) -> SmallBitSet {
        if states.is_empty() {
            return states;
        }
        if leading_space {
            states = self.step_byte(states, b' ');
            if states.is_empty() {
                return states;
            }
        }
        // Format `asn` into a stack buffer (max 10 ASCII digits for u32).
        let mut buf = [0u8; 10];
        let mut idx = 10usize;
        let mut val = asn;
        loop {
            idx -= 1;
            buf[idx] = b'0' + (val % 10) as u8;
            val /= 10;
            if val == 0 {
                break;
            }
        }
        for &b in &buf[idx..] {
            states = self.step_byte(states, b);
            if states.is_empty() {
                break;
            }
        }
        states
    }

    fn initial_state(&self) -> (SmallBitSet, bool) {
        let mut seed = SmallBitSet::EMPTY;
        seed.insert(self.start as usize);
        let init_set = self.eps_closure(seed, true, false);
        let accepts_empty = self
            .eps_closure(seed, true, true)
            .contains(self.accept as usize);
        (init_set, accepts_empty)
    }

    fn accepts_at_end(&self, states: SmallBitSet) -> bool {
        if states.is_empty() {
            return false;
        }
        self.eps_closure(states, false, true)
            .contains(self.accept as usize)
    }
}

// ---------------------------------------------------------------------------
// Bounded Lazy Subset ASN-Step DFA (`AsPathDfa`)
// ---------------------------------------------------------------------------

/// Complete deterministic finite automaton stepping whole ASNs over `Σ_ASN`.
///
/// State `0` is always the initial (0-hop) state; every state `q >= 1` represents
/// a non-empty AS-path prefix. Every `(q, sym_idx)` transition is defined so
/// [`Self::negate`] is an exact `O(|Q|)` bit-flip on `accept_end`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AsPathDfa {
    alphabet_len: usize,
    delta: Vec<u16>,
    accept_end: Vec<bool>,
}

impl AsPathDfa {
    /// Creates a 1-state constant DFA that accepts or rejects all AS paths.
    pub(crate) fn constant(alphabet_len: usize, accepts: bool) -> Self {
        Self {
            alphabet_len,
            delta: vec![0u16; alphabet_len],
            accept_end: vec![accepts],
        }
    }

    /// Returns the number of states `|Q|` in this DFA.
    #[allow(dead_code)]
    pub(crate) const fn state_count(&self) -> usize {
        self.accept_end.len()
    }

    /// Returns the next state from `state` on symbol `sym_idx`.
    #[inline]
    pub(crate) fn step(&self, state: u16, sym_idx: usize) -> u16 {
        self.delta[(state as usize) * self.alphabet_len + sym_idx]
    }

    /// Returns whether `state` is an accepting end-of-path state.
    #[inline]
    pub(crate) fn is_accepting(&self, state: u16) -> bool {
        self.accept_end[state as usize]
    }

    /// Returns the exact complement DFA in `O(|Q|)` via `accept_end` bit-flip.
    pub(crate) fn negate(&self) -> Self {
        Self {
            alphabet_len: self.alphabet_len,
            delta: self.delta.clone(),
            accept_end: self.accept_end.iter().map(|&b| !b).collect(),
        }
    }

    /// Evaluates whether concrete `as_path` (over `alphabet`) is accepted by this DFA.
    #[allow(dead_code)]
    pub(crate) fn accepts(&self, as_path: &[u32], alphabet: &[u32]) -> bool {
        let mut q = 0u16;
        for &asn in as_path {
            let Ok(sym_idx) = alphabet.binary_search(&asn) else {
                return false;
            };
            q = self.step(q, sym_idx);
        }
        self.is_accepting(q)
    }

    /// Composes two DFAs over the same alphabet using boolean combinator `combine`.
    fn product(
        &self,
        other: &Self,
        combine: impl Fn(bool, bool) -> bool,
    ) -> Result<Self, AsPathAutomatonError> {
        debug_assert_eq!(self.alphabet_len, other.alphabet_len);
        let alpha_len = self.alphabet_len;
        let mut state_map: FxHashMap<(u16, u16), u16> = FxHashMap::default();
        let mut queue: VecDeque<(u16, u16)> = VecDeque::new();
        let mut delta: Vec<u16> = Vec::new();
        let mut accept_end: Vec<bool> = Vec::new();

        state_map.insert((0, 0), 0);
        queue.push_back((0, 0));
        accept_end.push(combine(self.accept_end[0], other.accept_end[0]));

        while let Some((qa, qb)) = queue.pop_front() {
            for sym in 0..alpha_len {
                let na = self.step(qa, sym);
                let nb = other.step(qb, sym);
                let next_id = if let Some(&id) = state_map.get(&(na, nb)) {
                    id
                } else {
                    if accept_end.len() >= MAX_DFA_STATES_PER_REGEX {
                        return Err(AsPathAutomatonError::AutomatonBudgetExceeded {
                            kind: "dfa_states",
                            limit: MAX_DFA_STATES_PER_REGEX,
                        });
                    }
                    let id = u16::try_from(accept_end.len()).map_err(|_| {
                        AsPathAutomatonError::AutomatonBudgetExceeded {
                            kind: "dfa_states",
                            limit: MAX_DFA_STATES_PER_REGEX,
                        }
                    })?;
                    state_map.insert((na, nb), id);
                    accept_end.push(combine(
                        self.accept_end[na as usize],
                        other.accept_end[nb as usize],
                    ));
                    queue.push_back((na, nb));
                    id
                };
                delta.push(next_id);
            }
        }

        Ok(Self {
            alphabet_len: alpha_len,
            delta,
            accept_end,
        })
    }

    /// Intersection (`self ∧ other`) over the same alphabet.
    pub(crate) fn intersect(&self, other: &Self) -> Result<Self, AsPathAutomatonError> {
        self.product(other, |a, b| a && b)
    }

    /// Union (`self ∨ other`) over the same alphabet.
    pub(crate) fn union(&self, other: &Self) -> Result<Self, AsPathAutomatonError> {
        self.product(other, |a, b| a || b)
    }
}

/// Compiles a BGP AS-path regex into a deterministic ASN-step [`AsPathDfa`] over `alphabet`.
pub(crate) fn compile_regex_dfa(
    pattern: &str,
    alphabet: &[u32],
) -> Result<AsPathDfa, AsPathAutomatonError> {
    let trimmed = pattern.trim();
    if trimmed == ".*" {
        return Ok(AsPathDfa::constant(alphabet.len(), true));
    }
    let nfa = compile_nfa(pattern)?;
    let (init_nfa, accepts_empty) = nfa.initial_state();

    let alpha_len = alphabet.len();
    let mut non_init_map: FxHashMap<SmallBitSet, u16> = FxHashMap::default();
    let mut queue: VecDeque<(SmallBitSet, bool)> = VecDeque::new();
    let mut delta: Vec<u16> = Vec::new();
    let mut accept_end: Vec<bool> = Vec::new();

    // State 0 is strictly the 0-hop initial state (`has_consumed = false`).
    accept_end.push(accepts_empty);
    queue.push_back((init_nfa, false));

    while let Some((nfa_set, has_consumed)) = queue.pop_front() {
        for &asn in alphabet {
            let next_set = nfa.step_asn(nfa_set, asn, has_consumed);
            let next_id = if let Some(&id) = non_init_map.get(&next_set) {
                id
            } else {
                if accept_end.len() >= MAX_DFA_STATES_PER_REGEX {
                    return Err(AsPathAutomatonError::AutomatonBudgetExceeded {
                        kind: "dfa_states",
                        limit: MAX_DFA_STATES_PER_REGEX,
                    });
                }
                let id = u16::try_from(accept_end.len()).map_err(|_| {
                    AsPathAutomatonError::AutomatonBudgetExceeded {
                        kind: "dfa_states",
                        limit: MAX_DFA_STATES_PER_REGEX,
                    }
                })?;
                non_init_map.insert(next_set, id);
                accept_end.push(nfa.accepts_at_end(next_set));
                queue.push_back((next_set, true));
                id
            };
            delta.push(next_id);
        }
    }

    Ok(AsPathDfa {
        alphabet_len: alpha_len,
        delta,
        accept_end,
    })
}

/// Compiles an ordered [`AsPathAccessList`] (`Permit` / `Deny` first-match with
/// implicit deny) into a single deterministic [`AsPathDfa`] over `alphabet`.
pub(crate) fn compile_access_list_dfa(
    acl: &AsPathAccessList,
    alphabet: &[u32],
) -> Result<AsPathDfa, AsPathAutomatonError> {
    if acl.entries.is_empty() {
        return Ok(AsPathDfa::constant(alphabet.len(), false));
    }
    if acl.entries.len() == 1 {
        return if acl.entries[0].action == AclAction::Permit {
            compile_regex_dfa(&acl.entries[0].regex, alphabet)
        } else {
            Ok(AsPathDfa::constant(alphabet.len(), false))
        };
    }

    let mut entry_dfas = Vec::with_capacity(acl.entries.len());
    let mut actions = Vec::with_capacity(acl.entries.len());
    for entry in &acl.entries {
        entry_dfas.push(compile_regex_dfa(&entry.regex, alphabet)?);
        actions.push(entry.action == AclAction::Permit);
    }

    let eval_tuple = |tuple: &[u16]| -> bool {
        for (idx, &q) in tuple.iter().enumerate() {
            if entry_dfas[idx].is_accepting(q) {
                return actions[idx];
            }
        }
        false
    };

    let alpha_len = alphabet.len();
    let init = vec![0u16; entry_dfas.len()];
    let mut state_map: FxHashMap<Vec<u16>, u16> = FxHashMap::default();
    let mut queue: VecDeque<Vec<u16>> = VecDeque::new();
    let mut delta: Vec<u16> = Vec::new();
    let mut accept_end: Vec<bool> = Vec::new();

    accept_end.push(eval_tuple(&init));
    state_map.insert(init.clone(), 0);
    queue.push_back(init);

    while let Some(cur) = queue.pop_front() {
        for sym in 0..alpha_len {
            let next: Vec<u16> = cur
                .iter()
                .enumerate()
                .map(|(i, &q)| entry_dfas[i].step(q, sym))
                .collect();
            let next_id = if let Some(&id) = state_map.get(&next) {
                id
            } else {
                if accept_end.len() >= MAX_DFA_STATES_PER_REGEX {
                    return Err(AsPathAutomatonError::AutomatonBudgetExceeded {
                        kind: "dfa_states",
                        limit: MAX_DFA_STATES_PER_REGEX,
                    });
                }
                let id = u16::try_from(accept_end.len()).map_err(|_| {
                    AsPathAutomatonError::AutomatonBudgetExceeded {
                        kind: "dfa_states",
                        limit: MAX_DFA_STATES_PER_REGEX,
                    }
                })?;
                accept_end.push(eval_tuple(&next));
                state_map.insert(next.clone(), id);
                queue.push_back(next);
                id
            };
            delta.push(next_id);
        }
    }

    Ok(AsPathDfa {
        alphabet_len: alpha_len,
        delta,
        accept_end,
    })
}

// ---------------------------------------------------------------------------
// Symbolic ASN Equivalence Alphabet (`Σ_ASN`)
// ---------------------------------------------------------------------------

fn collect_ops_asns(ops: &[AsPathOp], session: BgpSessionContext, out: &mut BTreeSet<u32>) {
    if let Some(l) = session.local_as {
        out.insert(l);
    }
    if let Some(r) = session.remote_as {
        out.insert(r);
    }
    for op in ops {
        match op {
            AsPathOp::Prepend(exprs) => {
                for expr in exprs {
                    if let Some(a) = session.resolve_as(
                        *expr,
                        &[],
                        DEFAULT_FALLBACK_LOCAL_AS,
                        DEFAULT_FALLBACK_REMOTE_AS,
                    ) {
                        out.insert(a);
                    }
                }
            }
            AsPathOp::ReplaceAll(expr) => {
                if let Some(a) = session.resolve_as(
                    *expr,
                    &[],
                    DEFAULT_FALLBACK_LOCAL_AS,
                    DEFAULT_FALLBACK_REMOTE_AS,
                ) {
                    out.insert(a);
                }
            }
            AsPathOp::RemovePrivateAs {
                replace_as,
                retain_peer_as,
                ..
            } => {
                if let Some(a) = replace_as {
                    out.insert(*a);
                }
                if let Some(a) = retain_peer_as {
                    out.insert(*a);
                }
            }
            AsPathOp::AsOverride { peer_as, local_as } => {
                out.insert(*peer_as);
                out.insert(*local_as);
            }
        }
    }
}

fn scan_regex_into(pat: &str, literals: &mut BTreeSet<u32>, class_witnesses: &mut BTreeSet<u32>) {
    if let Ok(ast) = parse_as_path_regex(pat) {
        extract_asns_from_ast(&ast, literals, class_witnesses);
    }
}

fn scan_guards_into(
    config: &NeutralConfig,
    guards: &[&AsPathGuard],
    literals: &mut BTreeSet<u32>,
    class_witnesses: &mut BTreeSet<u32>,
) {
    for g in guards {
        collect_ops_asns(&g.ops_before, g.session, literals);
        if let Some(re) = &g.match_as_path_regex {
            scan_regex_into(re, literals, class_witnesses);
        }
        if let Some(re) = &g.match_not_as_path_regex {
            scan_regex_into(re, literals, class_witnesses);
        }
        for name in &g.match_as_path_lists {
            if let Some(acl) = config.policy.as_path_lists.get(name) {
                for e in &acl.entries {
                    scan_regex_into(&e.regex, literals, class_witnesses);
                }
            }
        }
    }
}

fn build_sentinel_asns(literals: &BTreeSet<u32>, class_witnesses: &BTreeSet<u32>) -> Vec<u32> {
    let mut sentinels = vec![
        PUBLIC_AS_SENTINEL_1,
        PUBLIC_AS_SENTINEL_2,
        PRIVATE_AS_SENTINEL_16,
        PRIVATE_AS_SENTINEL_32,
    ];
    if let Some(fresh_pub) =
        (64_496u32..=64_511).find(|a| !literals.contains(a) && !class_witnesses.contains(a))
    {
        sentinels.push(fresh_pub);
    }
    if let Some(fresh_priv) =
        (65_500u32..=65_534).find(|a| !literals.contains(a) && !class_witnesses.contains(a))
    {
        sentinels.push(fresh_priv);
    }
    sentinels
}

/// Builds the sorted finite symbolic ASN equivalence alphabet `Σ_ASN`
/// (capped at [`MAX_ASN_ALPHABET`] = 64).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_asn_alphabet(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    output_spec: Option<&OutputAsPathSpec<'_>>,
    output_hint: Option<&BgpRouteConstraints>,
    known_prepend: &[u32],
) -> Vec<u32> {
    let mut literals = refs.as_numbers.clone();
    let mut class_witnesses = BTreeSet::new();

    for pat in &refs.regex_patterns {
        scan_regex_into(pat, &mut literals, &mut class_witnesses);
    }
    if let Some(re) = &input.as_path_regex {
        scan_regex_into(re, &mut literals, &mut class_witnesses);
    }
    if let Some(pref) = &input.as_path_prefix {
        literals.extend(pref.iter().copied());
    }
    scan_guards_into(config, guards, &mut literals, &mut class_witnesses);
    if let Some(spec) = output_spec {
        collect_ops_asns(spec.ops_final, spec.session, &mut literals);
        if let Some(re) = spec.regex {
            scan_regex_into(re, &mut literals, &mut class_witnesses);
        }
        if let Some(pref) = spec.prefix {
            literals.extend(pref.iter().copied());
        }
    }
    if let Some(out) = output_hint {
        if let Some(re) = &out.as_path_regex {
            scan_regex_into(re, &mut literals, &mut class_witnesses);
        }
        if let Some(pref) = &out.as_path_prefix {
            literals.extend(pref.iter().copied());
        }
    }
    literals.extend(known_prepend.iter().copied());

    let sentinels = build_sentinel_asns(&literals, &class_witnesses);
    let mut combined: BTreeSet<u32> = BTreeSet::new();
    for a in sentinels.into_iter().chain(literals).chain(class_witnesses) {
        if combined.len() >= MAX_ASN_ALPHABET {
            break;
        }
        combined.insert(a);
    }
    combined.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Exact Transducer Preimage Compilation & Product-DFA BFS
// ---------------------------------------------------------------------------

/// Canonical letter-by-letter transducer for a sequence of [`AsPathOp`]s on a
/// non-empty input path (with `x_0` fixed if `LastAs` appears, and `all_private`
/// fixed if `RemovePrivateAs { all: false }` appears):
/// `T([x_0, ..., x_{n-1}]) = prefix ++ flat_map(body_map, [x_0, ..., x_{n-1}])`.
#[derive(Debug, Clone)]
struct CanonicalTransducer {
    prefix: Vec<u32>,
    body_map: Vec<Option<usize>>,
    strips_elements: bool,
    /// When `RemovePrivateAs { all: false }` is conditioned on `all_private == true`,
    /// input elements must all be private (and `prefix_before_op` must be all private).
    require_all_private: bool,
    /// When `RemovePrivateAs { all: false }` is conditioned on `all_private == false`,
    /// if the prepended prefix before the op didn't already contain a public ASN,
    /// the input path must contain at least one public ASN.
    require_some_public_in_input: bool,
}

fn ops_use_last_as(ops: &[AsPathOp]) -> bool {
    ops.iter().any(|op| match op {
        AsPathOp::Prepend(exprs) => exprs.iter().any(|e| matches!(e, AsExpr::LastAs)),
        AsPathOp::ReplaceAll(expr) => matches!(expr, AsExpr::LastAs),
        AsPathOp::RemovePrivateAs { .. } | AsPathOp::AsOverride { .. } => false,
    })
}

fn ops_have_conditional_remove_private(ops: &[AsPathOp]) -> bool {
    ops.iter()
        .any(|op| matches!(op, AsPathOp::RemovePrivateAs { all: false, .. }))
}

struct TransducerAcc {
    prefix: Vec<u32>,
    elem_map: Vec<Option<u32>>,
    require_all_private: bool,
    require_some_public_in_input: bool,
}

impl TransducerAcc {
    fn first_current(&self, alphabet: &[u32], first_input_asn: Option<u32>) -> Option<u32> {
        self.prefix.first().copied().or_else(|| {
            first_input_asn.and_then(|a0| {
                alphabet
                    .binary_search(&a0)
                    .ok()
                    .and_then(|idx| self.elem_map[idx])
            })
        })
    }

    fn resolve_expr(
        &self,
        expr: AsExpr,
        session: BgpSessionContext,
        alphabet: &[u32],
        first_input_asn: Option<u32>,
    ) -> Option<u32> {
        match expr {
            AsExpr::LastAs => self.first_current(alphabet, first_input_asn),
            other => session.resolve_as(
                other,
                &[],
                DEFAULT_FALLBACK_LOCAL_AS,
                DEFAULT_FALLBACK_REMOTE_AS,
            ),
        }
    }

    fn apply_remove_private(
        &mut self,
        all: bool,
        replace_as: Option<u32>,
        retain_peer_as: Option<u32>,
        cond_all_private: bool,
    ) -> bool {
        let applies = if all {
            true
        } else if cond_all_private {
            if self.prefix.iter().any(|&a| !is_private_as(a)) {
                return false;
            }
            self.require_all_private = true;
            true
        } else {
            if !self.prefix.iter().any(|&a| !is_private_as(a)) {
                self.require_some_public_in_input = true;
            }
            false
        };
        if applies {
            let map_fn = |a: u32| -> Option<u32> {
                if let Some(rep) = replace_as {
                    Some(if is_private_as(a) { rep } else { a })
                } else if is_private_as(a) && retain_peer_as.is_none_or(|p| a != p) {
                    None
                } else {
                    Some(a)
                }
            };
            self.prefix = self.prefix.iter().copied().filter_map(map_fn).collect();
            for slot in &mut self.elem_map {
                *slot = (*slot).and_then(map_fn);
            }
        }
        true
    }

    fn apply_op(
        &mut self,
        op: &AsPathOp,
        session: BgpSessionContext,
        alphabet: &[u32],
        first_input_asn: Option<u32>,
        cond_all_private: bool,
    ) -> bool {
        match op {
            AsPathOp::Prepend(exprs) => {
                let mut added = Vec::with_capacity(exprs.len());
                for &expr in exprs {
                    if let Some(a) = self.resolve_expr(expr, session, alphabet, first_input_asn) {
                        added.push(a);
                    }
                }
                added.extend_from_slice(&self.prefix);
                self.prefix = added;
            }
            AsPathOp::ReplaceAll(expr) => {
                if let Some(rep) = self.resolve_expr(*expr, session, alphabet, first_input_asn) {
                    self.prefix.fill(rep);
                    for slot in &mut self.elem_map {
                        if slot.is_some() {
                            *slot = Some(rep);
                        }
                    }
                }
            }
            AsPathOp::RemovePrivateAs {
                all,
                replace_as,
                retain_peer_as,
            } => {
                return self.apply_remove_private(
                    *all,
                    *replace_as,
                    *retain_peer_as,
                    cond_all_private,
                );
            }
            AsPathOp::AsOverride { peer_as, local_as } => {
                let map_fn = |a: u32| if a == *peer_as { *local_as } else { a };
                for a in &mut self.prefix {
                    *a = map_fn(*a);
                }
                for slot in &mut self.elem_map {
                    if let Some(v) = *slot {
                        *slot = Some(map_fn(v));
                    }
                }
            }
        }
        true
    }
}

/// Compiles `ops` into a [`CanonicalTransducer`] over `alphabet` for non-empty inputs.
fn compile_transducer(
    ops: &[AsPathOp],
    session: BgpSessionContext,
    alphabet: &[u32],
    first_input_asn: Option<u32>,
    cond_all_private: bool,
) -> Option<CanonicalTransducer> {
    let mut acc = TransducerAcc {
        prefix: Vec::new(),
        elem_map: alphabet.iter().copied().map(Some).collect(),
        require_all_private: false,
        require_some_public_in_input: false,
    };
    for op in ops {
        if !acc.apply_op(op, session, alphabet, first_input_asn, cond_all_private) {
            return None;
        }
    }
    if acc.require_all_private && acc.require_some_public_in_input {
        return None;
    }
    let mut body_map = Vec::with_capacity(alphabet.len());
    let mut strips_elements = false;
    for slot in acc.elem_map {
        match slot {
            None => {
                strips_elements = true;
                body_map.push(None);
            }
            Some(v) => body_map.push(Some(alphabet.binary_search(&v).ok()?)),
        }
    }
    Some(CanonicalTransducer {
        prefix: acc.prefix,
        body_map,
        strips_elements,
        require_all_private: acc.require_all_private,
        require_some_public_in_input: acc.require_some_public_in_input,
    })
}

/// Precompiled guard/constraint in the product DFA.
struct CompiledConstraint {
    dfa: Option<AsPathDfa>,
    ops: Vec<AsPathOp>,
    session: BgpSessionContext,
    len_ge: Option<u32>,
    len_le: Option<u32>,
    expected: bool,
}

fn compile_guard_constraint(
    config: &NeutralConfig,
    guard: &AsPathGuard,
    alphabet: &[u32],
) -> Result<CompiledConstraint, AsPathAutomatonError> {
    let mut combined_dfa: Option<AsPathDfa> = None;

    if !guard.match_as_path_lists.is_empty() {
        let mut lists_dfa: Option<AsPathDfa> = None;
        for name in &guard.match_as_path_lists {
            let dfa = if let Some(acl) = config.policy.as_path_lists.get(name) {
                compile_access_list_dfa(acl, alphabet)?
            } else {
                AsPathDfa::constant(alphabet.len(), false)
            };
            lists_dfa = Some(match lists_dfa {
                None => dfa,
                Some(prev) => prev.union(&dfa)?,
            });
        }
        combined_dfa = lists_dfa;
    }

    if let Some(re) = &guard.match_as_path_regex {
        let dfa = compile_regex_dfa(re, alphabet)?;
        combined_dfa = Some(match combined_dfa {
            None => dfa,
            Some(prev) => prev.intersect(&dfa)?,
        });
    }

    if let Some(not_re) = &guard.match_not_as_path_regex {
        let dfa = compile_regex_dfa(not_re, alphabet)?.negate();
        combined_dfa = Some(match combined_dfa {
            None => dfa,
            Some(prev) => prev.intersect(&dfa)?,
        });
    }

    Ok(CompiledConstraint {
        dfa: combined_dfa,
        ops: guard.ops_before.clone(),
        session: guard.session,
        len_ge: guard.match_as_path_length_ge,
        len_le: guard.match_as_path_length_le,
        expected: guard.expected,
    })
}

fn compile_prefix_dfa(prefix: &[u32], alphabet: &[u32]) -> Option<AsPathDfa> {
    let mut indices = Vec::with_capacity(prefix.len());
    for &asn in prefix {
        indices.push(alphabet.binary_search(&asn).ok()?);
    }
    let n = indices.len();
    let dead = u16::try_from(n + 1).ok()?;
    let n_u16 = u16::try_from(n).ok()?;
    let total = n + 2;
    let alpha_len = alphabet.len();
    let mut delta = vec![dead; total * alpha_len];
    for (i, &sym) in indices.iter().enumerate() {
        delta[i * alpha_len + sym] = u16::try_from(i + 1).ok()?;
    }
    for sym in 0..alpha_len {
        delta[n * alpha_len + sym] = n_u16;
    }
    let mut accept_end = vec![false; total];
    accept_end[n] = true;
    Some(AsPathDfa {
        alphabet_len: alpha_len,
        delta,
        accept_end,
    })
}

fn eval_as_path_guard(initial: &[u32], guard: &AsPathGuard, config: &NeutralConfig) -> bool {
    let current = apply_as_path_ops(initial, &guard.ops_before, guard.session);

    let list_ok = guard.match_as_path_lists.is_empty()
        || guard.match_as_path_lists.iter().any(|name| {
            config
                .policy
                .as_path_lists
                .get(name)
                .is_some_and(|ap| ap.matches(&current))
        });
    let re_ok = guard
        .match_as_path_regex
        .as_deref()
        .is_none_or(|re| matches_as_path_regex(re, &current));
    let not_re_ok = guard
        .match_not_as_path_regex
        .as_deref()
        .is_none_or(|re| !matches_as_path_regex(re, &current));
    let cur_len = u32::try_from(current.len()).unwrap_or(u32::MAX);
    let ge_ok = guard
        .match_as_path_length_ge
        .is_none_or(|min| cur_len >= min);
    let le_ok = guard
        .match_as_path_length_le
        .is_none_or(|max| cur_len <= max);

    (list_ok && re_ok && not_re_ok && ge_ok && le_ok) == guard.expected
}

#[allow(dead_code)]
fn eval_output_spec(initial: &[u32], spec: &OutputAsPathSpec<'_>) -> bool {
    let out = apply_as_path_ops(initial, spec.ops_final, spec.session);
    let re_ok = spec.regex.is_none_or(|re| matches_as_path_regex(re, &out));
    let len_ok = spec.length.is_none_or(|r| {
        let len = u32::try_from(out.len()).unwrap_or(u32::MAX);
        r.contains(&len)
    });
    let pref_ok = spec.prefix.is_none_or(|p| out.starts_with(p));
    let matched = re_ok && len_ok && pref_ok;
    if spec.negated { !matched } else { matched }
}

fn compute_as_path_length_bounds(
    guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    output_len: Option<(&RangeInclusive<u32>, (usize, usize), bool)>,
) -> Option<(usize, usize)> {
    let mut min_len: u32 = input.as_path_length.as_ref().map_or(0, |r| *r.start());
    let mut max_len: u32 = input.as_path_length.as_ref().map_or(u32::MAX, |r| *r.end());

    if let Some(in_pref) = &input.as_path_prefix {
        let pref_len = u32::try_from(in_pref.len()).unwrap_or(u32::MAX);
        min_len = min_len.max(pref_len);
    }

    for g in guards {
        if g.expected && !ops_contain_stripping(&g.ops_before) {
            let (min_add, max_add) = as_path_ops_added_len_bounds(&g.ops_before);
            let min_add_u32 = u32::try_from(min_add).unwrap_or(u32::MAX);
            let max_add_u32 = u32::try_from(max_add).unwrap_or(u32::MAX);
            if let Some(ge) = g.match_as_path_length_ge {
                min_len = min_len.max(ge.saturating_sub(max_add_u32));
            }
            if let Some(le) = g.match_as_path_length_le {
                if le < min_add_u32 {
                    return None;
                }
                max_len = max_len.min(le - min_add_u32);
            }
        }
    }

    if let Some((out_range, (min_add, max_add), has_strip)) = output_len
        && !has_strip
    {
        let min_add_u32 = u32::try_from(min_add).unwrap_or(u32::MAX);
        let max_add_u32 = u32::try_from(max_add).unwrap_or(u32::MAX);
        min_len = min_len.max(out_range.start().saturating_sub(max_add_u32));
        if *out_range.end() < min_add_u32 {
            return None;
        }
        max_len = max_len.min(out_range.end() - min_add_u32);
    }

    if min_len > max_len {
        return None;
    }

    let lo = usize::try_from(min_len).unwrap_or(usize::MAX);
    let hi = usize::try_from(max_len).unwrap_or(usize::MAX);
    Some((lo, hi))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProductKey {
    dfa_states: Vec<u16>,
    clamped_input_len: u8,
    clamped_strip_lens: Vec<u8>,
    seen_public: bool,
}

#[derive(Debug, Clone, Copy)]
struct BfsNode {
    parent: u32,
    sym: u8,
    depth: u8,
}

fn reconstruct_path(nodes: &[BfsNode], mut node_idx: usize, alphabet: &[u32]) -> Vec<u32> {
    let depth = nodes[node_idx].depth as usize;
    let mut path = Vec::with_capacity(depth);
    while nodes[node_idx].parent != u32::MAX {
        path.push(alphabet[nodes[node_idx].sym as usize]);
        node_idx = nodes[node_idx].parent as usize;
    }
    path.reverse();
    path
}

fn compute_len_cap(constraints: &[CompiledConstraint], min_len: usize, max_len: usize) -> u8 {
    let mut highest = min_len.min(MAX_SYMBOLIC_AS_PATH_LEN);
    if max_len < MAX_SYMBOLIC_AS_PATH_LEN {
        highest = highest.max(max_len + 1);
    }
    for c in constraints {
        if let Some(ge) = c.len_ge {
            highest = highest.max((ge as usize).min(MAX_SYMBOLIC_AS_PATH_LEN));
        }
        if let Some(le) = c.len_le {
            highest = highest.max(((le as usize).saturating_add(1)).min(MAX_SYMBOLIC_AS_PATH_LEN));
        }
    }
    u8::try_from(highest.min(MAX_SYMBOLIC_AS_PATH_LEN)).unwrap_or(u8::MAX)
}

struct PreparedProduct<'a> {
    alphabet: &'a [u32],
    constraints: &'a [CompiledConstraint],
    transducers: Vec<CanonicalTransducer>,
    dfa_indices: Vec<Option<usize>>,
    dfa_refs: Vec<(&'a AsPathDfa, usize)>,
    strip_indices: Vec<Option<usize>>,
    strip_constraint_ids: Vec<usize>,
    len_cap: u8,
    require_all_private: bool,
    require_some_public: bool,
}

impl<'a> PreparedProduct<'a> {
    fn build(
        alphabet: &'a [u32],
        constraints: &'a [CompiledConstraint],
        input_prefix: Option<&[u32]>,
        min_len: usize,
        max_len: usize,
        fixed_first_sym: Option<usize>,
        cond_all_private: bool,
    ) -> Option<(Self, ProductKey)> {
        let first_asn = fixed_first_sym.map(|idx| alphabet[idx]);
        let mut transducers = Vec::with_capacity(constraints.len());
        let mut require_all_private = false;
        let mut require_some_public = false;
        for c in constraints {
            let t = compile_transducer(&c.ops, c.session, alphabet, first_asn, cond_all_private)?;
            require_all_private |= t.require_all_private;
            require_some_public |= t.require_some_public_in_input;
            transducers.push(t);
        }
        if require_all_private && require_some_public {
            return None;
        }
        if let Some(pref) = input_prefix {
            if let (Some(a0), Some(&p0)) = (first_asn, pref.first())
                && a0 != p0
            {
                return None;
            }
            if require_all_private && pref.iter().any(|&a| !is_private_as(a)) {
                return None;
            }
        }

        let mut dfa_indices = Vec::with_capacity(constraints.len());
        let mut dfa_refs = Vec::new();
        let mut strip_indices = Vec::with_capacity(constraints.len());
        let mut strip_constraint_ids = Vec::new();
        for (ci, c) in constraints.iter().enumerate() {
            dfa_indices.push(c.dfa.as_ref().map(|dfa| {
                let slot = dfa_refs.len();
                dfa_refs.push((dfa, ci));
                slot
            }));
            if transducers[ci].strips_elements && (c.len_ge.is_some() || c.len_le.is_some()) {
                let slot = strip_constraint_ids.len();
                strip_indices.push(Some(slot));
                strip_constraint_ids.push(ci);
            } else {
                strip_indices.push(None);
            }
        }

        let len_cap = compute_len_cap(constraints, min_len, max_len);
        let mut init_dfa_states = Vec::with_capacity(dfa_refs.len());
        for &(dfa, ci) in &dfa_refs {
            let mut q = 0u16;
            for &asn in &transducers[ci].prefix {
                let sym = alphabet.binary_search(&asn).ok()?;
                q = dfa.step(q, sym);
            }
            init_dfa_states.push(q);
        }
        let init_strip_lens = strip_constraint_ids
            .iter()
            .map(|&ci| {
                u8::try_from(transducers[ci].prefix.len().min(usize::from(len_cap)))
                    .unwrap_or(len_cap)
            })
            .collect();
        let init_key = ProductKey {
            dfa_states: init_dfa_states,
            clamped_input_len: 0,
            clamped_strip_lens: init_strip_lens,
            seen_public: false,
        };
        let prepared = Self {
            alphabet,
            constraints,
            transducers,
            dfa_indices,
            dfa_refs,
            strip_indices,
            strip_constraint_ids,
            len_cap,
            require_all_private,
            require_some_public,
        };
        Some((prepared, init_key))
    }

    fn is_goal(&self, key: &ProductKey, depth: usize, min_len: usize, max_len: usize) -> bool {
        if depth == 0 || depth < min_len || depth > max_len {
            return false;
        }
        if self.require_some_public && !key.seen_public {
            return false;
        }
        for (ci, c) in self.constraints.iter().enumerate() {
            let dfa_ok = self.dfa_indices[ci]
                .is_none_or(|slot| self.dfa_refs[slot].0.is_accepting(key.dfa_states[slot]));
            let eff_len = if let Some(slot) = self.strip_indices[ci] {
                u32::from(key.clamped_strip_lens[slot])
            } else {
                u32::try_from(self.transducers[ci].prefix.len().saturating_add(depth))
                    .unwrap_or(u32::MAX)
            };
            let ge_ok = c.len_ge.is_none_or(|ge| eff_len >= ge);
            let le_ok = c.len_le.is_none_or(|le| eff_len <= le);
            if (dfa_ok && ge_ok && le_ok) != c.expected {
                return false;
            }
        }
        true
    }

    fn step_key(&self, key: &ProductKey, sym: usize, next_depth: usize) -> ProductKey {
        let next_dfa_states = self
            .dfa_refs
            .iter()
            .enumerate()
            .map(|(slot, &(dfa, ci))| {
                let q = key.dfa_states[slot];
                match self.transducers[ci].body_map[sym] {
                    Some(out_sym) => dfa.step(q, out_sym),
                    None => q,
                }
            })
            .collect();
        let next_strip_lens = self
            .strip_constraint_ids
            .iter()
            .enumerate()
            .map(|(slot, &ci)| {
                let cur = key.clamped_strip_lens[slot];
                if self.transducers[ci].body_map[sym].is_some() {
                    cur.saturating_add(1).min(self.len_cap)
                } else {
                    cur
                }
            })
            .collect();
        let clamped_input_len =
            u8::try_from(next_depth.min(usize::from(self.len_cap))).unwrap_or(self.len_cap);
        ProductKey {
            dfa_states: next_dfa_states,
            clamped_input_len,
            clamped_strip_lens: next_strip_lens,
            seen_public: key.seen_public
                || (self.require_some_public && !is_private_as(self.alphabet[sym])),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_conditioned_bfs(
    alphabet: &[u32],
    constraints: &[CompiledConstraint],
    input_prefix: Option<&[u32]>,
    min_len: usize,
    max_len: usize,
    fixed_first_sym: Option<usize>,
    cond_all_private: bool,
    extra_check: &dyn Fn(&[u32]) -> bool,
) -> Result<Option<Vec<u32>>, AsPathAutomatonError> {
    let Some((prod, init_key)) = PreparedProduct::build(
        alphabet,
        constraints,
        input_prefix,
        min_len,
        max_len,
        fixed_first_sym,
        cond_all_private,
    ) else {
        return Ok(None);
    };
    if alphabet.is_empty() {
        return Ok(None);
    }

    let mut visited: FxHashSet<ProductKey> = FxHashSet::default();
    let mut nodes: Vec<BfsNode> = Vec::with_capacity(256);
    let mut queue: VecDeque<(usize, ProductKey)> = VecDeque::new();
    nodes.push(BfsNode {
        parent: u32::MAX,
        sym: 0,
        depth: 0,
    });
    visited.insert(init_key.clone());
    queue.push_back((0, init_key));

    let max_bfs_depth = max_len.min(MAX_SYMBOLIC_AS_PATH_LEN);
    while let Some((node_idx, key)) = queue.pop_front() {
        let depth = nodes[node_idx].depth as usize;
        if depth >= max_bfs_depth {
            continue;
        }
        let next_depth = depth + 1;
        let forced_sym = if depth == 0 && fixed_first_sym.is_some() {
            fixed_first_sym
        } else if let Some(pref) = input_prefix
            && depth < pref.len()
        {
            match alphabet.binary_search(&pref[depth]) {
                Ok(s) => Some(s),
                Err(_) => continue,
            }
        } else {
            None
        };
        let sym_range = forced_sym.map_or(0..=(alphabet.len() - 1), |s| s..=s);

        for sym in sym_range {
            if prod.require_all_private && !is_private_as(alphabet[sym]) {
                continue;
            }
            let next_key = prod.step_key(&key, sym, next_depth);
            let child_idx = nodes.len();
            nodes.push(BfsNode {
                parent: u32::try_from(node_idx).unwrap_or(u32::MAX),
                sym: u8::try_from(sym).unwrap_or(0),
                depth: u8::try_from(next_depth).unwrap_or(u8::MAX),
            });
            if prod.is_goal(&next_key, next_depth, min_len, max_len) {
                let cand = reconstruct_path(&nodes, child_idx, alphabet);
                if extra_check(&cand) {
                    return Ok(Some(cand));
                }
            }
            if visited.insert(next_key.clone()) {
                if visited.len() > MAX_PRODUCT_DFA_STATES {
                    return Err(AsPathAutomatonError::AutomatonBudgetExceeded {
                        kind: "product_dfa_states",
                        limit: MAX_PRODUCT_DFA_STATES,
                    });
                }
                queue.push_back((child_idx, next_key));
            }
        }
    }
    Ok(None)
}

fn compile_all_constraints(
    config: &NeutralConfig,
    guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    output_spec: Option<&OutputAsPathSpec<'_>>,
    alphabet: &[u32],
) -> Result<Vec<CompiledConstraint>, AsPathAutomatonError> {
    let mut constraints: Vec<CompiledConstraint> = Vec::with_capacity(guards.len() + 2);
    if let Some(in_re) = &input.as_path_regex {
        constraints.push(CompiledConstraint {
            dfa: Some(compile_regex_dfa(in_re, alphabet)?),
            ops: Vec::new(),
            session: BgpSessionContext::default(),
            len_ge: None,
            len_le: None,
            expected: true,
        });
    }
    for g in guards {
        constraints.push(compile_guard_constraint(config, g, alphabet)?);
    }
    if let Some(spec) = output_spec {
        let mut out_dfa: Option<AsPathDfa> = None;
        if let Some(re) = spec.regex {
            out_dfa = Some(compile_regex_dfa(re, alphabet)?);
        }
        if let Some(pref) = spec.prefix {
            let pref_dfa = compile_prefix_dfa(pref, alphabet)
                .unwrap_or_else(|| AsPathDfa::constant(alphabet.len(), false));
            out_dfa = Some(match out_dfa {
                None => pref_dfa,
                Some(prev) => prev.intersect(&pref_dfa)?,
            });
        }
        constraints.push(CompiledConstraint {
            dfa: out_dfa,
            ops: spec.ops_final.to_vec(),
            session: spec.session,
            len_ge: spec.length.map(|r| *r.start()),
            len_le: spec.length.map(|r| *r.end()),
            expected: !spec.negated,
        });
    }
    Ok(constraints)
}

fn run_product_search_loop(
    alphabet: &[u32],
    constraints: &[CompiledConstraint],
    input_prefix: Option<&[u32]>,
    min_len: usize,
    max_len: usize,
    verified_check: &dyn Fn(&[u32]) -> bool,
) -> Result<Option<Vec<u32>>, AsPathAutomatonError> {
    let needs_last_as = constraints.iter().any(|c| ops_use_last_as(&c.ops));
    let needs_cond_priv = constraints
        .iter()
        .any(|c| ops_have_conditional_remove_private(&c.ops));
    let priv_modes: &[bool] = if needs_cond_priv {
        &[true, false]
    } else {
        &[false]
    };
    let first_choices: Vec<Option<usize>> = if needs_last_as {
        (0..alphabet.len()).map(Some).collect()
    } else {
        vec![None]
    };

    let mut best: Option<Vec<u32>> = None;
    for &cond_priv in priv_modes {
        for &first_sym in &first_choices {
            let effective_max = best.as_ref().map_or(max_len, |b| max_len.min(b.len()));
            if let Some(cand) = run_conditioned_bfs(
                alphabet,
                constraints,
                input_prefix,
                min_len.max(1),
                effective_max,
                first_sym,
                cond_priv,
                verified_check,
            )? {
                let is_better = best
                    .as_ref()
                    .is_none_or(|b| (cand.len(), cand.as_slice()) < (b.len(), b.as_slice()));
                if is_better {
                    best = Some(cand);
                }
            }
        }
    }
    Ok(best)
}

/// Exact AS-path constraint solver returning the lexicographically first,
/// shortest-length concrete `Vec<u32>` witness, or a typed [`AsPathAutomatonError`]
/// if a regex is invalid or exceeds NFA/DFA/Product-DFA caps.
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) fn try_solve_as_path_exact(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    output_spec: Option<&OutputAsPathSpec<'_>>,
    extra_check: &dyn Fn(&[u32]) -> bool,
) -> Result<Option<Vec<u32>>, AsPathAutomatonError> {
    let out_len_hint = output_spec.and_then(|s| {
        (!s.negated).then_some(s.length).flatten().map(|r| {
            (
                r,
                as_path_ops_added_len_bounds(s.ops_final),
                ops_contain_stripping(s.ops_final),
            )
        })
    });
    let Some((min_len, max_len)) = compute_as_path_length_bounds(guards, input, out_len_hint)
    else {
        return Ok(None);
    };

    if min_len == 0 && empty_input_matches(config, guards, input, output_spec, extra_check) {
        return Ok(Some(Vec::new()));
    }
    if max_len == 0 {
        return Ok(None);
    }

    let alphabet = build_asn_alphabet(config, refs, guards, input, output_spec, None, &[]);
    if alphabet.is_empty() {
        return Ok(None);
    }
    let constraints = compile_all_constraints(config, guards, input, output_spec, &alphabet)?;
    let verified_check = |cand: &[u32]| -> bool {
        guards.iter().all(|g| eval_as_path_guard(cand, g, config))
            && output_spec.is_none_or(|s| eval_output_spec(cand, s))
            && extra_check(cand)
    };
    run_product_search_loop(
        &alphabet,
        &constraints,
        input.as_path_prefix.as_deref(),
        min_len,
        max_len,
        &verified_check,
    )
}

fn empty_input_matches(
    config: &NeutralConfig,
    guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    output_spec: Option<&OutputAsPathSpec<'_>>,
    extra_check: &dyn Fn(&[u32]) -> bool,
) -> bool {
    input
        .as_path_regex
        .as_deref()
        .is_none_or(|re| matches_as_path_regex(re, &[]))
        && input
            .as_path_prefix
            .as_deref()
            .is_none_or(<[u32]>::is_empty)
        && guards.iter().all(|g| eval_as_path_guard(&[], g, config))
        && output_spec.is_none_or(|s| eval_output_spec(&[], s))
        && extra_check(&[])
}

/// Backward-compatible crate-internal entry point used by `minesweeper/mod.rs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn solve_as_path(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    known_prepend: &[u32],
    _extra_target_lens: &[usize],
    output_len_hint: Option<(&RangeInclusive<u32>, (usize, usize))>,
    extra_check: impl Fn(&[u32]) -> bool,
) -> Option<Vec<u32>> {
    // Pass 1: When `output` constraints are provided, try compiling them directly
    // into the product DFA (positive, then negated for violated-output queries)
    // using `known_prepend` as the prepend prefix.
    if let Some(out_c) = output
        && (out_c.as_path_regex.is_some()
            || out_c.as_path_length.is_some()
            || out_c.as_path_prefix.is_some())
    {
        let ops_hint: Vec<AsPathOp> = if known_prepend.is_empty() {
            Vec::new()
        } else {
            vec![AsPathOp::Prepend(
                known_prepend.iter().copied().map(AsExpr::Literal).collect(),
            )]
        };
        for negated in [false, true] {
            let spec = OutputAsPathSpec {
                ops_final: &ops_hint,
                session: BgpSessionContext::default(),
                regex: out_c.as_path_regex.as_deref(),
                length: out_c.as_path_length.as_ref(),
                prefix: out_c.as_path_prefix.as_deref(),
                negated,
            };
            // Only apply `extra_check` + guard verification; ignore `spec`'s own
            // ops_hint mismatch when `state.as_ops` involves LastAs/ReplaceAll by
            // falling through to Pass 2 if Pass 1 returns None.
            if let Ok(Some(w)) = try_solve_as_path_with_hint(
                config,
                refs,
                guards,
                input,
                Some(&spec),
                output,
                known_prepend,
                output_len_hint,
                &extra_check,
            ) {
                return Some(w);
            }
        }
    }

    // Pass 2: General exact product-DFA BFS over `(input + guards)` filtered by `extra_check`.
    try_solve_as_path_with_hint(
        config,
        refs,
        guards,
        input,
        None,
        output,
        known_prepend,
        output_len_hint,
        &extra_check,
    )
    .ok()
    .flatten()
}

#[allow(clippy::too_many_arguments)]
fn try_solve_as_path_with_hint(
    config: &NeutralConfig,
    refs: &PolicyRefs,
    guards: &[&AsPathGuard],
    input: &BgpRouteConstraints,
    output_spec: Option<&OutputAsPathSpec<'_>>,
    output_hint: Option<&BgpRouteConstraints>,
    known_prepend: &[u32],
    output_len_hint: Option<(&RangeInclusive<u32>, (usize, usize))>,
    extra_check: &dyn Fn(&[u32]) -> bool,
) -> Result<Option<Vec<u32>>, AsPathAutomatonError> {
    let out_len_bound = output_len_hint.map(|(r, b)| (r, b, false));
    let Some((min_len, max_len)) = compute_as_path_length_bounds(guards, input, out_len_bound)
    else {
        return Ok(None);
    };

    if min_len == 0 && empty_input_matches(config, guards, input, None, extra_check) {
        return Ok(Some(Vec::new()));
    }
    if max_len == 0 {
        return Ok(None);
    }

    let alphabet = build_asn_alphabet(
        config,
        refs,
        guards,
        input,
        output_spec,
        output_hint,
        known_prepend,
    );
    if alphabet.is_empty() {
        return Ok(None);
    }

    let constraints = compile_all_constraints(config, guards, input, output_spec, &alphabet)?;
    let verified_check = |cand: &[u32]| -> bool {
        guards.iter().all(|g| eval_as_path_guard(cand, g, config)) && extra_check(cand)
    };
    run_product_search_loop(
        &alphabet,
        &constraints,
        input.as_path_prefix.as_deref(),
        min_len,
        max_len,
        &verified_check,
    )
}

// ---------------------------------------------------------------------------
// Unit & Proptest Differential Suite
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::AsPathAccessListEntry;
    use proptest::prelude::*;

    fn empty_guard_with_regex(re: &str) -> AsPathGuard {
        AsPathGuard {
            ops_before: Vec::new(),
            session: BgpSessionContext::default(),
            match_as_path_lists: Vec::new(),
            match_as_path_regex: Some(re.to_string()),
            match_not_as_path_regex: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            expected: true,
        }
    }

    #[test]
    fn tdd_i06_quantifier_bounds_not_scraped_as_asns() {
        let mut set = BTreeSet::new();
        extract_asns_from_regex("^65001_{2,4}$", &mut set);
        assert!(set.contains(&65001));
        assert!(!set.contains(&2), "quantifier min bound 2 leaked as ASN");
        assert!(!set.contains(&4), "quantifier max bound 4 leaked as ASN");

        let mut set2 = BTreeSet::new();
        extract_asns_from_regex("^(65100 ){3,5}65200$", &mut set2);
        assert!(set2.contains(&65100));
        assert!(set2.contains(&65200));
        assert!(!set2.contains(&3));
        assert!(!set2.contains(&5));
    }

    #[test]
    fn tdd_i06_multi_guard_intersection_len_4_to_6() {
        let config = NeutralConfig::default();
        let mut refs = PolicyRefs::default();
        refs.regex_patterns.push("^65100_".to_string());
        refs.regex_patterns.push("_65200$".to_string());
        refs.regex_patterns.push("_65999_".to_string());
        refs.as_numbers.extend([65100, 65200, 65999]);

        let g1 = AsPathGuard {
            ops_before: Vec::new(),
            session: BgpSessionContext::default(),
            match_as_path_lists: Vec::new(),
            match_as_path_regex: Some("^65100_".to_string()),
            match_not_as_path_regex: None,
            match_as_path_length_ge: Some(4),
            match_as_path_length_le: Some(6),
            expected: true,
        };
        let g2 = AsPathGuard {
            ops_before: Vec::new(),
            session: BgpSessionContext::default(),
            match_as_path_lists: Vec::new(),
            match_as_path_regex: Some("_65200$".to_string()),
            match_not_as_path_regex: Some("_65999_".to_string()),
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            expected: true,
        };
        let input = BgpRouteConstraints::new();
        let w = solve_as_path(
            &config,
            &refs,
            &[&g1, &g2],
            &input,
            None,
            &[],
            &[],
            None,
            |_| true,
        )
        .expect("multi-guard intersection should be satisfiable");
        assert_eq!(w.len(), 4);
        assert_eq!(w[0], 65100);
        assert_eq!(w[3], 65200);
        assert!(!w.contains(&65999));
        assert!(matches_as_path_regex("^65100_", &w));
        assert!(matches_as_path_regex("_65200$", &w));
        assert!(!matches_as_path_regex("_65999_", &w));
    }

    #[test]
    fn tdd_i06_char_class_witness_synthesis() {
        let config = NeutralConfig::default();
        let mut refs = PolicyRefs::default();
        refs.regex_patterns.push("^6500[1-3]$".to_string());
        let g = empty_guard_with_regex("^6500[1-3]$");
        let input = BgpRouteConstraints::new();
        let w = solve_as_path(&config, &refs, &[&g], &input, None, &[], &[], None, |_| {
            true
        })
        .expect("char class ^6500[1-3]$ should synthesize witness");
        assert_eq!(w, vec![65001]);

        // Negated character class `^6500[^0-2]$` -> synthesizes 65003.
        let g_neg = empty_guard_with_regex("^6500[^0-2]$");
        let w_neg = try_solve_as_path_exact(
            &config,
            &PolicyRefs::default(),
            &[&g_neg],
            &input,
            None,
            &|_| true,
        )
        .unwrap()
        .expect("negated char class should synthesize witness");
        assert_eq!(w_neg, vec![65003]);
        assert!(matches_as_path_regex("^6500[^0-2]$", &w_neg));
    }

    #[test]
    fn alternation_and_lexicographically_first_shortest_witness() {
        let config = NeutralConfig::default();
        let g = empty_guard_with_regex("^(65003|65001|65002)_65010$");
        let w = try_solve_as_path_exact(
            &config,
            &PolicyRefs::default(),
            &[&g],
            &BgpRouteConstraints::new(),
            None,
            &|_| true,
        )
        .unwrap()
        .expect("alternation should be satisfiable");
        assert_eq!(w, vec![65001, 65010]);
    }

    #[test]
    fn ordered_as_path_access_list_permit_deny_dfa() {
        let acl = AsPathAccessList {
            name: "TRANSIT_FILTER".to_string(),
            entries: vec![
                AsPathAccessListEntry {
                    action: AclAction::Deny,
                    regex: "^65001_65999$".to_string(),
                },
                AsPathAccessListEntry {
                    action: AclAction::Permit,
                    regex: "^65001_".to_string(),
                },
            ],
        };
        let alphabet = vec![64496, 65001, 65002, 65999];
        let dfa = compile_access_list_dfa(&acl, &alphabet).unwrap();
        let neg = dfa.negate();

        let samples: &[&[u32]] = &[
            &[],
            &[65001],
            &[65001, 65999],
            &[65001, 65002],
            &[65001, 65002, 65999],
            &[65002, 65001],
        ];
        for s in samples {
            assert_eq!(
                dfa.accepts(s, &alphabet),
                acl.matches(s),
                "ACL DFA mismatch on {s:?}"
            );
            assert_eq!(
                neg.accepts(s, &alphabet),
                !acl.matches(s),
                "negated ACL DFA mismatch on {s:?}"
            );
        }

        // Solve for a path permitted by TRANSIT_FILTER ending with 65999 (must have len >= 3
        // because len-2 `[65001, 65999]` is denied by entry 0!).
        let mut config = NeutralConfig::default();
        config
            .policy_mut()
            .as_path_lists
            .insert("TRANSIT_FILTER".to_string(), acl);
        let g = AsPathGuard {
            ops_before: Vec::new(),
            session: BgpSessionContext::default(),
            match_as_path_lists: vec!["TRANSIT_FILTER".to_string()],
            match_as_path_regex: Some("_65999$".to_string()),
            match_not_as_path_regex: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            expected: true,
        };
        let w = try_solve_as_path_exact(
            &config,
            &PolicyRefs::default(),
            &[&g],
            &BgpRouteConstraints::new(),
            None,
            &|_| true,
        )
        .unwrap()
        .expect("should find len-3 path bypassing entry 0 deny");
        assert_eq!(w.len(), 3);
        assert_eq!(w[0], 65001);
        assert_eq!(w[2], 65999);
        assert!(config.policy.as_path_lists["TRANSIT_FILTER"].matches(&w));
    }

    #[test]
    fn transducer_prepend_replace_all_and_last_as() {
        let config = NeutralConfig::default();
        let refs = PolicyRefs::default();
        let input = BgpRouteConstraints::new();

        // 1. Prepend([65100, 65100]) with output `^65100 65100 65200$` -> input `[65200]`.
        let prepend_ops = vec![AsPathOp::Prepend(vec![
            AsExpr::Literal(65100),
            AsExpr::Literal(65100),
        ])];
        let spec = OutputAsPathSpec {
            ops_final: &prepend_ops,
            session: BgpSessionContext::default(),
            regex: Some("^65100 65100 65200$"),
            length: None,
            prefix: None,
            negated: false,
        };
        let w = try_solve_as_path_exact(&config, &refs, &[], &input, Some(&spec), &|_| true)
            .unwrap()
            .unwrap();
        assert_eq!(w, vec![65200]);

        // 2. ReplaceAll(65500) with output `^65500 65500 65500$` -> length-3 input.
        let rep_ops = vec![AsPathOp::ReplaceAll(AsExpr::Literal(65500))];
        let rep_spec = OutputAsPathSpec {
            ops_final: &rep_ops,
            session: BgpSessionContext::default(),
            regex: Some("^65500 65500 65500$"),
            length: None,
            prefix: None,
            negated: false,
        };
        let w_rep =
            try_solve_as_path_exact(&config, &refs, &[], &input, Some(&rep_spec), &|_| true)
                .unwrap()
                .unwrap();
        assert_eq!(w_rep.len(), 3);
        assert_eq!(
            apply_as_path_ops(&w_rep, &rep_ops, BgpSessionContext::default()),
            vec![65500, 65500, 65500]
        );

        // 3. LastAs on empty input (`^$` -> `[]`), non-empty (`^65200 65200$` -> `[65200]`),
        // and unsat (`^65200 65300$` -> `None`).
        let last_ops = vec![AsPathOp::Prepend(vec![AsExpr::LastAs])];
        let spec_empty = OutputAsPathSpec {
            ops_final: &last_ops,
            session: BgpSessionContext::default(),
            regex: Some("^$"),
            length: None,
            prefix: None,
            negated: false,
        };
        assert_eq!(
            try_solve_as_path_exact(&config, &refs, &[], &input, Some(&spec_empty), &|_| true)
                .unwrap(),
            Some(vec![])
        );

        let spec_dup = OutputAsPathSpec {
            ops_final: &last_ops,
            session: BgpSessionContext::default(),
            regex: Some("^65200 65200$"),
            length: None,
            prefix: None,
            negated: false,
        };
        assert_eq!(
            try_solve_as_path_exact(&config, &refs, &[], &input, Some(&spec_dup), &|_| true)
                .unwrap(),
            Some(vec![65200])
        );

        let spec_unsat = OutputAsPathSpec {
            ops_final: &last_ops,
            session: BgpSessionContext::default(),
            regex: Some("^65200 65300$"),
            length: None,
            prefix: None,
            negated: false,
        };
        assert_eq!(
            try_solve_as_path_exact(&config, &refs, &[], &input, Some(&spec_unsat), &|_| true)
                .unwrap(),
            None
        );
    }

    #[test]
    fn transducer_remove_private_as_and_as_override() {
        let config = NeutralConfig::default();
        let refs = PolicyRefs::default();

        // 1. Standard `remove-private-as` (all: false): strips iff ALL ASNs are private.
        let rpa_std = vec![AsPathOp::RemovePrivateAs {
            all: false,
            replace_as: None,
            retain_peer_as: None,
        }];
        let spec_stripped = OutputAsPathSpec {
            ops_final: &rpa_std,
            session: BgpSessionContext::default(),
            regex: Some("^$"),
            length: None,
            prefix: None,
            negated: false,
        };
        let in_nonempty = BgpRouteConstraints::new().with_as_path_length(1..=2);
        let w_priv = try_solve_as_path_exact(
            &config,
            &refs,
            &[],
            &in_nonempty,
            Some(&spec_stripped),
            &|_| true,
        )
        .unwrap()
        .expect("should synthesize all-private input");
        assert_eq!(w_priv.len(), 1);
        assert!(is_private_as(w_priv[0]));
        assert!(apply_as_path_ops(&w_priv, &rpa_std, BgpSessionContext::default()).is_empty());

        // Require private ASN 64512 to SURVIVE standard remove-private-as -> must include a public ASN!
        let spec_survive = OutputAsPathSpec {
            ops_final: &rpa_std,
            session: BgpSessionContext::default(),
            regex: Some("_64512_"),
            length: None,
            prefix: None,
            negated: false,
        };
        let w_mixed = try_solve_as_path_exact(
            &config,
            &refs,
            &[],
            &BgpRouteConstraints::new(),
            Some(&spec_survive),
            &|_| true,
        )
        .unwrap()
        .expect("should synthesize mixed public+private input");
        assert!(w_mixed.contains(&64512));
        assert!(w_mixed.iter().any(|&a| !is_private_as(a)));
        assert_eq!(
            apply_as_path_ops(&w_mixed, &rpa_std, BgpSessionContext::default()),
            w_mixed
        );

        // 2. `remove-private-as all replace-as`: replaces private ASNs with 65001.
        let rpa_rep = vec![AsPathOp::RemovePrivateAs {
            all: true,
            replace_as: Some(65001),
            retain_peer_as: None,
        }];
        let g_no_65001 = AsPathGuard {
            ops_before: Vec::new(),
            session: BgpSessionContext::default(),
            match_as_path_lists: Vec::new(),
            match_as_path_regex: None,
            match_not_as_path_regex: Some("_65001_".to_string()),
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            expected: true,
        };
        let spec_rep = OutputAsPathSpec {
            ops_final: &rpa_rep,
            session: BgpSessionContext::default(),
            regex: Some("^65001 64496$"),
            length: None,
            prefix: None,
            negated: false,
        };
        let w_rpa_rep = try_solve_as_path_exact(
            &config,
            &refs,
            &[&g_no_65001],
            &BgpRouteConstraints::new(),
            Some(&spec_rep),
            &|_| true,
        )
        .unwrap()
        .expect("should synthesize private ASN replaced by 65001");
        assert_eq!(w_rpa_rep.len(), 2);
        assert!(is_private_as(w_rpa_rep[0]));
        assert_eq!(w_rpa_rep[1], 64496);
        assert_eq!(
            apply_as_path_ops(&w_rpa_rep, &rpa_rep, BgpSessionContext::default()),
            vec![65001, 64496]
        );
    }

    #[test]
    fn transducer_as_override() {
        let config = NeutralConfig::default();
        let refs = PolicyRefs::default();
        let override_ops = vec![AsPathOp::AsOverride {
            peer_as: 65002,
            local_as: 65001,
        }];
        let g_starts_65002 = empty_guard_with_regex("^65002_");
        let spec_ov = OutputAsPathSpec {
            ops_final: &override_ops,
            session: BgpSessionContext::default(),
            regex: Some("^65001 65003$"),
            length: None,
            prefix: None,
            negated: false,
        };
        let w_ov = try_solve_as_path_exact(
            &config,
            &refs,
            &[&g_starts_65002],
            &BgpRouteConstraints::new(),
            Some(&spec_ov),
            &|_| true,
        )
        .unwrap()
        .expect("as-override should map [65002, 65003] -> [65001, 65003]");
        assert_eq!(w_ov, vec![65002, 65003]);
    }

    #[test]
    fn automaton_budget_exceeded_caps_enforced() {
        // 1. NFA state cap (`MAX_NFA_STATES = 512`).
        let nfa_budget_err = compile_nfa("[0-9]{600}").unwrap_err();
        assert_eq!(
            nfa_budget_err,
            AsPathAutomatonError::AutomatonBudgetExceeded {
                kind: "nfa_states",
                limit: MAX_NFA_STATES,
            }
        );

        // 2. DFA state cap (`MAX_DFA_STATES_PER_REGEX = 2_048`):
        // Sliding 12-hop binary window over {65001, 65002} requires 2^12 = 4,096 > 2,048 DFA states.
        let alpha = vec![65001, 65002];
        let dfa_budget_err = compile_regex_dfa(".*65001( (65001|65002)){11}$", &alpha).unwrap_err();
        assert_eq!(
            dfa_budget_err,
            AsPathAutomatonError::AutomatonBudgetExceeded {
                kind: "dfa_states",
                limit: MAX_DFA_STATES_PER_REGEX,
            }
        );

        // 3. Product-DFA state cap (`MAX_PRODUCT_DFA_STATES = 16_384`):
        // Two independent 8-hop sliding windows over disjoint ASN pairs ({65001,65002} vs
        // {65003,65004}), each <= 256 states (< 2,048), whose reachable product is 256 * 256
        // = 65,536 > 16,384.
        let config = NeutralConfig::default();
        let g1 = empty_guard_with_regex(".*65001(( 6500[34])* 6500[12]){7}( 6500[34])*$");
        let g2 = empty_guard_with_regex(".*65003(( 6500[12])* 6500[34]){7}( 6500[12])*$");
        let input = BgpRouteConstraints::new().with_as_path_length(18..=20);
        let res = try_solve_as_path_exact(
            &config,
            &PolicyRefs::default(),
            &[&g1, &g2],
            &input,
            None,
            &|_| false,
        );
        assert_eq!(
            res,
            Err(AsPathAutomatonError::AutomatonBudgetExceeded {
                kind: "product_dfa_states",
                limit: MAX_PRODUCT_DFA_STATES,
            })
        );
    }

    #[test]
    fn small_bitset_boundary_bits() {
        let mut bs = SmallBitSet::EMPTY;
        assert!(bs.is_empty());
        for &bit in &[0usize, 63, 64, 255, 511] {
            bs.insert(bit);
            assert!(bs.contains(bit));
        }
        assert!(!bs.contains(1));
        assert!(!bs.contains(MAX_NFA_STATES));
        let ones: Vec<usize> = bs.iter_ones().collect();
        assert_eq!(ones, vec![0, 63, 64, 255, 511]);
    }

    #[test]
    fn negated_guard_and_remove_private_as_all_stripping() {
        let config = NeutralConfig::default();
        let refs = PolicyRefs::default();

        // Guard with `expected == false`: must NOT match (`^65100_` AND `len <= 2`).
        let g_neg = AsPathGuard {
            ops_before: Vec::new(),
            session: BgpSessionContext::default(),
            match_as_path_lists: Vec::new(),
            match_as_path_regex: Some("^65100_".to_string()),
            match_not_as_path_regex: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: Some(2),
            expected: false,
        };
        let input = BgpRouteConstraints::new().with_as_path_prefix(vec![65100]);
        let w = try_solve_as_path_exact(&config, &refs, &[&g_neg], &input, None, &|_| true)
            .unwrap()
            .expect("len-3 path starting with 65100 fails (starts_with_65100 && len <= 2)");
        assert_eq!(w.len(), 3);
        assert_eq!(w[0], 65100);
        assert!(eval_as_path_guard(&w, &g_neg, &config));

        // `remove-private-as all` (stripping): input len 2..=2, output `^64496$` (len 1).
        let rpa_all = vec![AsPathOp::RemovePrivateAs {
            all: true,
            replace_as: None,
            retain_peer_as: None,
        }];
        let out_range = 1..=1;
        let spec = OutputAsPathSpec {
            ops_final: &rpa_all,
            session: BgpSessionContext::default(),
            regex: Some("^64496$"),
            length: Some(&out_range),
            prefix: None,
            negated: false,
        };
        let in_len2 = BgpRouteConstraints::new().with_as_path_length(2..=2);
        let w_strip =
            try_solve_as_path_exact(&config, &refs, &[], &in_len2, Some(&spec), &|_| true)
                .unwrap()
                .expect("should synthesize 1 public + 1 private ASN");
        assert_eq!(w_strip.len(), 2);
        assert_eq!(
            apply_as_path_ops(&w_strip, &rpa_all, BgpSessionContext::default()),
            vec![64496]
        );
    }

    #[test]
    fn invalid_regex_returns_typed_error() {
        assert!(matches!(
            parse_as_path_regex("(65001"),
            Err(AsPathAutomatonError::InvalidRegex(_))
        ));
        assert!(matches!(
            parse_as_path_regex("65001{5,2}"),
            Err(AsPathAutomatonError::InvalidRegex(_))
        ));
        assert!(matches!(
            parse_as_path_regex("[65001"),
            Err(AsPathAutomatonError::InvalidRegex(_))
        ));
    }

    fn arb_as_path_regex() -> impl Strategy<Value = String> {
        let atoms = prop_oneof![
            Just("65001".to_string()),
            Just("65002".to_string()),
            Just("65003".to_string()),
            Just("6500[1-3]".to_string()),
            Just("6500[^1]".to_string()),
            Just("\\d+".to_string()),
            Just("_65001_".to_string()),
            Just("_65002_".to_string()),
            Just("(65001|65002)".to_string()),
            Just("(?:65002|65003)".to_string()),
            Just("65001{1,2}".to_string()),
            Just("(65001 ){0,2}65002".to_string()),
            Just(".*".to_string()),
        ];
        (
            prop::bool::ANY,
            prop::collection::vec(atoms, 1..=3),
            prop::bool::ANY,
        )
            .prop_map(|(anchor_start, parts, anchor_end)| {
                let mut s = String::new();
                if anchor_start {
                    s.push('^');
                }
                s.push_str(&parts.join("_"));
                if anchor_end {
                    s.push('$');
                }
                s
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn proptest_dfa_matches_ir_regex_oracle(
            pattern in arb_as_path_regex(),
            paths in prop::collection::vec(
                prop::collection::vec(prop_oneof![Just(65001u32), Just(65002u32), Just(65003u32), Just(64496u32)], 0..=5),
                1..=12,
            ),
        ) {
            let alphabet = vec![64496, 65001, 65002, 65003];
            if let Ok(dfa) = compile_regex_dfa(&pattern, &alphabet) {
                let neg = dfa.negate();
                for path in &paths {
                    let expected = matches_as_path_regex(&pattern, path);
                    prop_assert_eq!(
                        dfa.accepts(path, &alphabet),
                        expected,
                        "DFA mismatch for pattern={:?}, path={:?}",
                        pattern,
                        path
                    );
                    prop_assert_eq!(
                        neg.accepts(path, &alphabet),
                        !expected,
                        "Negated DFA mismatch for pattern={:?}, path={:?}",
                        pattern,
                        path
                    );
                }
            }
        }
    }
}
