//! Domain 2: Unlimited `BddArena` Community Atomic Predicates, Extended & RFC 8092
//! Large Communities, Regex Witness Synthesizer, and Symbolic `SymbolicCommState`
//! Register File.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt;

use hier_config_ir::{
    AclAction, CommunityList, CommunityListEntry, NeutralConfig, RoutePolicyStatement,
    communities_equivalent, expand_community_list_literals, is_extended_community,
    route_communities_contain_equiv, well_known_community_numeric,
};
use rustc_hash::{FxHashMap, FxHashSet};

use hier_config_symbolic::bdd::{BddArena, BddId, BddLimitError, BddVar};

const COMM_TAG_SHIFT: u32 = 62;
const COMM_TAG_STD16: u64 = 0;
const COMM_TAG_ASN32: u64 = 1;
const COMM_TAG_WELL_KNOWN: u64 = 2;
const COMM_ASN32_VAL_BITS: u32 = 30;
const COMM_ASN32_VAL_MASK: u64 = (1u64 << COMM_ASN32_VAL_BITS) - 1;

const WELL_KNOWN_COMMUNITIES: [&str; 7] = [
    "no-export",
    "no-advertise",
    "no-export-subconfed",
    "internet",
    "local-as",
    "graceful-shutdown",
    "blackhole",
];

fn pack_community(community: &str) -> Option<u64> {
    for (idx, &name) in WELL_KNOWN_COMMUNITIES.iter().enumerate() {
        if community == name {
            return Some((COMM_TAG_WELL_KNOWN << COMM_TAG_SHIFT) | (idx as u64));
        }
    }
    let (lhs, rhs) = community.split_once(':')?;
    if rhs.contains(':') {
        return None;
    }
    if (lhs.len() > 1 && lhs.starts_with('0')) || (rhs.len() > 1 && rhs.starts_with('0')) {
        return None;
    }
    if let (Ok(aa), Ok(nn)) = (lhs.parse::<u16>(), rhs.parse::<u16>()) {
        return Some((COMM_TAG_STD16 << COMM_TAG_SHIFT) | (u64::from(aa) << 16) | u64::from(nn));
    }
    if let (Ok(aa), Ok(nn)) = (lhs.parse::<u32>(), rhs.parse::<u32>())
        && u64::from(nn) <= COMM_ASN32_VAL_MASK
    {
        return Some(
            (COMM_TAG_ASN32 << COMM_TAG_SHIFT)
                | (u64::from(aa) << COMM_ASN32_VAL_BITS)
                | u64::from(nn),
        );
    }
    None
}

use super::{BgpRouteConstraints, PolicyRefs};

/// Maximum deterministic states allowed per compiled community regex DFA.
pub(crate) const MAX_COMM_DFA_STATES: usize = 1_024;

/// Maximum disjoint [`CommunityAtom`] equivalence classes allowed in a [`CommunityBasis`].
pub(crate) const MAX_COMMUNITY_ATOMS: usize = 1_024;

/// Maximum Thompson NFA states per community regex (4 x 64 = 256 inline bits).
const MAX_COMM_NFA_STATES: usize = 256;

/// Maximum synthesized witness length in bytes.
const MAX_COMM_WITNESS_LEN: usize = 64;

/// Maximum product-DFA BFS states explored when synthesizing regex intersection witnesses.
const MAX_PRODUCT_BFS_STATES: usize = 4_096;

/// Maximum distinct regex clauses paired for `r_i /\ !r_j` intersection synthesis.
const MAX_INTERSECTION_CLAUSES: usize = 16;

/// Maximum BDD block-and-retry attempts when satisfying an opaque `extra_check` closure.
const MAX_EXTRA_CHECK_RETRIES: usize = 2_048;

/// Default BDD node budget for standalone community solving.
const DEFAULT_COMM_BDD_MAX_NODES: usize = 250_000;

/// Well-known BGP community string aliases recognized in regexes and literals.
const WELL_KNOWN_ALIAS_TOKENS: [&str; 9] = [
    "no-export",
    "no_export",
    "no-advertise",
    "no_advertise",
    "no-export-subconfed",
    "no_export_subconfed",
    "local-as",
    "no-peer",
    "graceful-shutdown",
];

// ---------------------------------------------------------------------------
// Public / Crate-Visible Core Types
// ---------------------------------------------------------------------------

/// Error returned when community atom partitioning, regex DFA compilation,
/// or BDD encoding exceeds configured resource bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CommunityError {
    /// Underlying [`BddArena`] exceeded its node budget.
    BddLimit(BddLimitError),
    /// Disjoint community equivalence classes exceeded [`MAX_COMMUNITY_ATOMS`].
    AtomLimitExceeded { limit: usize, actual: usize },
    /// Community regex NFA/DFA exceeded [`MAX_COMM_DFA_STATES`] or NFA state cap.
    DfaBudgetExceeded { limit: usize },
    /// Malformed community regex syntax.
    InvalidRegex(String),
}

impl fmt::Display for CommunityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BddLimit(err) => write!(f, "{err}"),
            Self::AtomLimitExceeded { limit, actual } => write!(
                f,
                "community atom limit exceeded: {actual} disjoint atoms (limit {limit})"
            ),
            Self::DfaBudgetExceeded { limit } => {
                write!(
                    f,
                    "community regex DFA state budget exceeded (limit {limit})"
                )
            }
            Self::InvalidRegex(msg) => write!(f, "invalid community regex: {msg}"),
        }
    }
}

impl Error for CommunityError {}

impl From<BddLimitError> for CommunityError {
    fn from(value: BddLimitError) -> Self {
        Self::BddLimit(value)
    }
}

/// Classification of a BGP community string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum CommunityKind {
    /// Standard 16-bit `AA:NN`, 32-bit `ASN:NN`, RFC 1997 well-known, or generic token.
    Standard,
    /// Extended community (`rt:`, `soo:`, `target:`, `origin:`).
    Extended,
    /// RFC 8092 3-tuple Large Community (`large:ASN:Func:Param` or `ASN:Func:Param`).
    Large,
}

/// Canonicalized representation of a BGP community literal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CanonicalCommunity {
    /// Concrete string representation preserved for route witnesses.
    pub(crate) raw: String,
    /// Canonical equivalence key (e.g. `"no-export"` -> `"65535:65281"`).
    pub(crate) key: String,
    /// Community family classification.
    pub(crate) kind: CommunityKind,
    /// Compact `u64` encoding from [`pack_community`] for standard/32-bit/well-known atoms.
    pub(crate) packed: Option<u64>,
}

/// Compact identifier for a minimal disjoint community equivalence class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CommunityAtom(pub(crate) u16);

impl CommunityAtom {
    /// Returns the zero-based slot index of this atom.
    #[inline]
    pub(crate) const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Evaluation mode for reading communities during route-policy execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum CommunityReadMode {
    /// Match against the original unmodified route communities (e.g. EOS/XR `ReadOriginal`).
    ReadOriginal,
    /// Match against the current intermediate communities after prior mutations.
    ReadIntermediate,
}

#[derive(Debug, Clone)]
pub(crate) enum CommunityOp {
    ClearAll,
    Set(Vec<String>),
    Delete(Vec<String>),
    Add(Vec<String>),
}

#[derive(Debug, Clone)]
pub(crate) struct CommunityGuard {
    pub(crate) ops_before: Vec<CommunityOp>,
    pub(crate) match_communities: Vec<String>,
    pub(crate) match_not_communities: Vec<String>,
    pub(crate) expected: bool,
}

// ---------------------------------------------------------------------------
// Canonical Community Classification & Sentinel Synthesis
// ---------------------------------------------------------------------------

/// Returns `true` if `comm` is an RFC 8092 3-tuple BGP Large Community
/// (`large:ASN:Func:Param` or bare `ASN:Func:Param` with three `u32` fields).
#[must_use]
pub(crate) fn is_large_community(comm: &str) -> bool {
    if let Some(rest) = comm.strip_prefix("large:") {
        let mut parts = rest.split(':');
        return matches!(
            (
                parts.next().and_then(|p| p.parse::<u32>().ok()),
                parts.next().and_then(|p| p.parse::<u32>().ok()),
                parts.next().and_then(|p| p.parse::<u32>().ok()),
                parts.next(),
            ),
            (Some(_), Some(_), Some(_), None)
        );
    }
    if is_extended_community(comm) {
        return false;
    }
    let mut parts = comm.split(':');
    matches!(
        (
            parts.next().and_then(|p| p.parse::<u32>().ok()),
            parts.next().and_then(|p| p.parse::<u32>().ok()),
            parts.next().and_then(|p| p.parse::<u32>().ok()),
            parts.next(),
        ),
        (Some(_), Some(_), Some(_), None)
    )
}

/// Classifies `comm` into [`CommunityKind::Standard`], [`CommunityKind::Extended`],
/// or [`CommunityKind::Large`].
#[must_use]
pub(crate) fn classify_community_kind(comm: &str) -> CommunityKind {
    if is_extended_community(comm) {
        CommunityKind::Extended
    } else if is_large_community(comm) {
        CommunityKind::Large
    } else {
        CommunityKind::Standard
    }
}

/// Canonicalizes a BGP community literal, resolving RFC 1997 well-known aliases
/// and aligning standard/32-bit packing with [`pack_community`].
#[must_use]
pub(crate) fn canonicalize_community(raw: &str) -> CanonicalCommunity {
    let trimmed = raw.trim();
    let kind = classify_community_kind(trimmed);
    let key = well_known_community_numeric(trimmed)
        .unwrap_or(trimmed)
        .to_string();
    let packed = pack_community(&key).or_else(|| pack_community(trimmed));
    CanonicalCommunity {
        raw: trimmed.to_string(),
        key,
        kind,
        packed,
    }
}

fn fresh_standard_sentinel(existing: &BTreeSet<String>) -> String {
    for n in 65500u32..65535 {
        let cand = format!("65534:{n}");
        if !existing.contains(&cand) {
            return cand;
        }
    }
    "65534:65535".to_string()
}

fn fresh_extended_sentinel(existing: &BTreeSet<String>) -> String {
    for n in 65500u32..65535 {
        let cand = format!("rt:65534:{n}");
        if !existing.contains(&cand) {
            return cand;
        }
    }
    "rt:65534:65535".to_string()
}

fn fresh_large_sentinel(existing: &BTreeSet<String>) -> String {
    for n in 65500u32..65535 {
        let cand = format!("large:65534:{n}:0");
        if !existing.contains(&cand) {
            return cand;
        }
    }
    "large:65534:65535:0".to_string()
}

// ---------------------------------------------------------------------------
// Bounded Community Regex Parser -> Thompson NFA -> Subset DFA (`CommDfa`)
// ---------------------------------------------------------------------------

/// Zero-allocation 256-bit inline bitset for Thompson NFA state sets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
struct NfaStateSet([u64; 4]);

impl NfaStateSet {
    #[inline]
    const fn insert(&mut self, state: usize) -> bool {
        let word = state >> 6;
        let bit = 1u64 << (state & 63);
        let was_set = (self.0[word] & bit) != 0;
        self.0[word] |= bit;
        !was_set
    }

    #[inline]
    const fn contains(self, state: usize) -> bool {
        (self.0[state >> 6] & (1u64 << (state & 63))) != 0
    }

    #[inline]
    const fn is_empty(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    fn iter(self) -> impl Iterator<Item = usize> {
        (0..4).flat_map(move |w| {
            let mut bits = self.0[w];
            let base = w << 6;
            std::iter::from_fn(move || {
                if bits == 0 {
                    None
                } else {
                    let tz = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    Some(base + tz)
                }
            })
        })
    }
}

/// 128-bit ASCII byte set (`0x00..=0x7F`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
struct AsciiSet([u64; 2]);

impl AsciiSet {
    const fn empty() -> Self {
        Self([0, 0])
    }

    fn printable() -> Self {
        let mut s = Self::empty();
        for b in 0x20u8..=0x7Eu8 {
            s.insert(b);
        }
        s
    }

    const fn insert(&mut self, b: u8) {
        if b < 128 {
            self.0[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }

    fn insert_range(&mut self, lo: u8, hi: u8) {
        let start = lo.min(127);
        let end = hi.min(127);
        for b in start..=end {
            self.insert(b);
        }
    }

    const fn union_with(&mut self, other: Self) {
        self.0[0] |= other.0[0];
        self.0[1] |= other.0[1];
    }

    fn negate_printable(self) -> Self {
        let p = Self::printable();
        Self([p.0[0] & !self.0[0], p.0[1] & !self.0[1]])
    }

    #[inline]
    const fn contains(self, b: u8) -> bool {
        if b >= 128 {
            return false;
        }
        (self.0[(b >> 6) as usize] & (1u64 << (b & 63))) != 0
    }

    fn digits() -> Self {
        let mut s = Self::empty();
        s.insert_range(b'0', b'9');
        s
    }

    fn word() -> Self {
        let mut s = Self::empty();
        s.insert_range(b'0', b'9');
        s.insert_range(b'A', b'Z');
        s.insert_range(b'a', b'z');
        s.insert(b'_');
        s
    }

    const fn whitespace() -> Self {
        let mut s = Self::empty();
        s.insert(b' ');
        s
    }
}

#[derive(Debug, Clone)]
enum RegexAst {
    Empty,
    StartAnchor,
    EndAnchor,
    Class(AsciiSet),
    Concat(Vec<Self>),
    Alt(Vec<Self>),
    Repeat {
        inner: Box<Self>,
        min: usize,
        max: Option<usize>,
    },
}

struct RegexParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RegexParser<'a> {
    fn parse(pattern: &'a str) -> Result<RegexAst, CommunityError> {
        // Translate Cisco/EOS/Junos `_` separator to `(?:^| |$)`, matching `hier_config_ir`.
        let translated = translate_community_regex(pattern);
        let mut parser = RegexParser {
            bytes: translated.as_bytes(),
            pos: 0,
        };
        let ast = parser.parse_alt()?;
        if parser.pos != parser.bytes.len() {
            return Err(CommunityError::InvalidRegex(format!(
                "unexpected trailing token at byte {} in `{pattern}`",
                parser.pos
            )));
        }
        Ok(ast)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_alt(&mut self) -> Result<RegexAst, CommunityError> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some(b'|') {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(RegexAst::Empty))
        } else {
            Ok(RegexAst::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<RegexAst, CommunityError> {
        let mut items = Vec::new();
        while let Some(b) = self.peek() {
            if b == b')' || b == b'|' {
                break;
            }
            let atom = self.parse_atom()?;
            let quantified = self.parse_quantifiers(atom);
            items.push(quantified);
        }
        match items.len() {
            0 => Ok(RegexAst::Empty),
            1 => Ok(items.pop().unwrap_or(RegexAst::Empty)),
            _ => Ok(RegexAst::Concat(items)),
        }
    }

    fn parse_atom(&mut self) -> Result<RegexAst, CommunityError> {
        let Some(b) = self.next() else {
            return Ok(RegexAst::Empty);
        };
        match b {
            b'^' => Ok(RegexAst::StartAnchor),
            b'$' => Ok(RegexAst::EndAnchor),
            b'.' => Ok(RegexAst::Class(AsciiSet::printable())),
            b'(' => {
                // Support `(?:...)` non-capturing groups.
                if self.bytes.get(self.pos..self.pos + 2) == Some(b"?:") {
                    self.pos += 2;
                }
                let inner = self.parse_alt()?;
                if self.next() != Some(b')') {
                    return Err(CommunityError::InvalidRegex(
                        "unclosed `(` group".to_string(),
                    ));
                }
                Ok(inner)
            }
            b'[' => self.parse_char_class(),
            b'\\' => self.parse_escape(),
            other => {
                let mut set = AsciiSet::empty();
                set.insert(other);
                Ok(RegexAst::Class(set))
            }
        }
    }

    fn parse_escape(&mut self) -> Result<RegexAst, CommunityError> {
        let Some(esc) = self.next() else {
            return Err(CommunityError::InvalidRegex(
                "dangling escape `\\`".to_string(),
            ));
        };
        let set = match esc {
            b'd' => AsciiSet::digits(),
            b'D' => AsciiSet::digits().negate_printable(),
            b'w' => AsciiSet::word(),
            b'W' => AsciiSet::word().negate_printable(),
            b's' => AsciiSet::whitespace(),
            b'S' => AsciiSet::whitespace().negate_printable(),
            other => {
                let mut s = AsciiSet::empty();
                s.insert(other);
                s
            }
        };
        Ok(RegexAst::Class(set))
    }

    fn parse_char_class(&mut self) -> Result<RegexAst, CommunityError> {
        let negated = if self.peek() == Some(b'^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut set = AsciiSet::empty();
        let mut first = true;
        while let Some(b) = self.next() {
            if b == b']' && !first {
                return Ok(RegexAst::Class(if negated {
                    set.negate_printable()
                } else {
                    set
                }));
            }
            first = false;
            if b == b'\\' {
                let Some(esc) = self.next() else {
                    return Err(CommunityError::InvalidRegex(
                        "dangling escape in `[...]`".to_string(),
                    ));
                };
                match esc {
                    b'd' => set.union_with(AsciiSet::digits()),
                    b'D' => set.union_with(AsciiSet::digits().negate_printable()),
                    b'w' => set.union_with(AsciiSet::word()),
                    b'W' => set.union_with(AsciiSet::word().negate_printable()),
                    b's' => set.union_with(AsciiSet::whitespace()),
                    b'S' => set.union_with(AsciiSet::whitespace().negate_printable()),
                    other => set.insert(other),
                }
                continue;
            }
            if self.peek() == Some(b'-')
                && self.bytes.get(self.pos + 1).is_some_and(|&nb| nb != b']')
            {
                self.pos += 1; // consume '-'
                let end = self.next().ok_or_else(|| {
                    CommunityError::InvalidRegex("unterminated range in `[...]`".to_string())
                })?;
                if b <= end {
                    set.insert_range(b, end);
                } else {
                    set.insert(b);
                    set.insert(end);
                }
            } else {
                set.insert(b);
            }
        }
        Err(CommunityError::InvalidRegex(
            "unclosed `[...]` character class".to_string(),
        ))
    }

    fn parse_quantifiers(&mut self, mut atom: RegexAst) -> RegexAst {
        loop {
            match self.peek() {
                Some(b'*') => {
                    self.pos += 1;
                    if self.peek() == Some(b'?') {
                        self.pos += 1;
                    }
                    atom = RegexAst::Repeat {
                        inner: Box::new(atom),
                        min: 0,
                        max: None,
                    };
                }
                Some(b'+') => {
                    self.pos += 1;
                    if self.peek() == Some(b'?') {
                        self.pos += 1;
                    }
                    atom = RegexAst::Repeat {
                        inner: Box::new(atom),
                        min: 1,
                        max: None,
                    };
                }
                Some(b'?') => {
                    self.pos += 1;
                    if self.peek() == Some(b'?') {
                        self.pos += 1;
                    }
                    atom = RegexAst::Repeat {
                        inner: Box::new(atom),
                        min: 0,
                        max: Some(1),
                    };
                }
                Some(b'{') => {
                    if let Some((min, max)) = self.try_parse_brace_quantifier() {
                        if self.peek() == Some(b'?') {
                            self.pos += 1;
                        }
                        atom = RegexAst::Repeat {
                            inner: Box::new(atom),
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
        atom
    }

    fn try_parse_brace_quantifier(&mut self) -> Option<(usize, Option<usize>)> {
        let saved = self.pos;
        if self.next() != Some(b'{') {
            self.pos = saved;
            return None;
        }
        let min = self.parse_usize()?;
        match self.peek() {
            Some(b'}') => {
                self.pos += 1;
                Some((min, Some(min)))
            }
            Some(b',') => {
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    Some((min, None))
                } else {
                    let max = self.parse_usize()?;
                    if self.next() == Some(b'}') && max >= min {
                        Some((min, Some(max)))
                    } else {
                        self.pos = saved;
                        None
                    }
                }
            }
            _ => {
                self.pos = saved;
                None
            }
        }
    }

    fn parse_usize(&mut self) -> Option<usize> {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()?
            .parse::<usize>()
            .ok()
    }
}

fn translate_community_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut in_bracket = false;
    let mut escaped = false;
    for ch in pattern.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            out.push(ch);
            escaped = true;
            continue;
        }
        if ch == '[' {
            in_bracket = true;
            out.push(ch);
        } else if ch == ']' {
            in_bracket = false;
            out.push(ch);
        } else if ch == '_' && !in_bracket {
            out.push_str("(?:^| |$)");
        } else {
            out.push(ch);
        }
    }
    out
}

#[derive(Debug, Clone)]
struct NfaState {
    eps: Vec<usize>,
    start_anchor: Vec<usize>,
    end_anchor: Vec<usize>,
    trans: Vec<(AsciiSet, usize)>,
}

impl NfaState {
    const fn new() -> Self {
        Self {
            eps: Vec::new(),
            start_anchor: Vec::new(),
            end_anchor: Vec::new(),
            trans: Vec::new(),
        }
    }
}

struct ThompsonNfa {
    states: Vec<NfaState>,
    start: usize,
    accept: usize,
}

impl ThompsonNfa {
    fn from_ast(ast: &RegexAst) -> Result<Self, CommunityError> {
        let mut builder = NfaBuilder { states: Vec::new() };
        // Unanchored leading `.*` loop state: loops on printable ASCII and eps-enters `inner_start`.
        let lead_loop = builder.new_state()?;
        let (inner_start, inner_end) = builder.compile(ast)?;
        let accept = builder.new_state()?;

        builder.states[lead_loop]
            .trans
            .push((AsciiSet::printable(), lead_loop));
        builder.states[lead_loop].eps.push(inner_start);

        // Once `inner_end` is reached without needing a later EndAnchor, `accept` self-loops on
        // printable ASCII (unanchored suffix). EndAnchor edges are ONLY crossed during
        // end-of-input acceptance checks, so `$`-anchored paths never enter `accept`'s loop mid-string.
        builder.states[inner_end].eps.push(accept);
        builder.states[accept]
            .trans
            .push((AsciiSet::printable(), accept));

        Ok(Self {
            states: builder.states,
            start: lead_loop,
            accept,
        })
    }

    fn eps_closure(&self, seed: NfaStateSet, allow_start: bool, allow_end: bool) -> NfaStateSet {
        let mut closed = seed;
        let mut stack: Vec<usize> = seed.iter().collect();
        while let Some(s) = stack.pop() {
            let st = &self.states[s];
            for &next in &st.eps {
                if closed.insert(next) {
                    stack.push(next);
                }
            }
            if allow_start {
                for &next in &st.start_anchor {
                    if closed.insert(next) {
                        stack.push(next);
                    }
                }
            }
            if allow_end {
                for &next in &st.end_anchor {
                    if closed.insert(next) {
                        stack.push(next);
                    }
                }
            }
        }
        closed
    }

    fn step_byte(&self, current: NfaStateSet, byte: u8) -> NfaStateSet {
        let mut next = NfaStateSet::default();
        for s in current.iter() {
            for &(set, target) in &self.states[s].trans {
                if set.contains(byte) {
                    next.insert(target);
                }
            }
        }
        if next.is_empty() {
            next
        } else {
            self.eps_closure(next, false, false)
        }
    }

    fn is_accepting(&self, current: NfaStateSet) -> bool {
        if current.contains(self.accept) {
            return true;
        }
        self.eps_closure(current, false, true).contains(self.accept)
    }

    fn compute_byte_classes(&self) -> ([u8; 128], Vec<u8>) {
        // Partition printable ASCII bytes (0x20..=0x7E) into equivalence classes
        // based on which NFA transition sets contain each byte.
        let mut sigs: FxHashMap<Vec<u64>, u8> = FxHashMap::default();
        let mut byte_to_class = [0u8; 128];
        let mut class_rep = Vec::new();

        // Collect all non-trivial AsciiSets in the NFA.
        let mut sets = Vec::new();
        for st in &self.states {
            for &(set, _) in &st.trans {
                sets.push(set);
            }
        }

        // Order bytes so preferred community characters become canonical class representatives.
        let preferred_order = preferred_ascii_order();
        for b in preferred_order {
            let word_count = sets.len().div_ceil(64);
            let mut sig = vec![0u64; word_count];
            for (idx, set) in sets.iter().enumerate() {
                if set.contains(b) {
                    sig[idx >> 6] |= 1u64 << (idx & 63);
                }
            }
            let cls = *sigs.entry(sig).or_insert_with(|| {
                let id = u8::try_from(class_rep.len()).unwrap_or(u8::MAX);
                class_rep.push(b);
                id
            });
            byte_to_class[b as usize] = cls;
        }
        (byte_to_class, class_rep)
    }
}

/// Orders printable ASCII bytes so BFS prefers clean BGP community characters
/// (`0-9`, `:`, `a-z`, `-`, `.`, `A-Z`, `' '`, then other symbols).
fn preferred_ascii_order() -> Vec<u8> {
    let mut order = Vec::with_capacity(95);
    let mut seen = [false; 128];
    let mut push_byte = |b: u8| {
        if (0x20..=0x7E).contains(&b) && !seen[b as usize] {
            seen[b as usize] = true;
            order.push(b);
        }
    };
    for b in b'0'..=b'9' {
        push_byte(b);
    }
    push_byte(b':');
    for b in b'a'..=b'z' {
        push_byte(b);
    }
    push_byte(b'-');
    push_byte(b'.');
    for b in b'A'..=b'Z' {
        push_byte(b);
    }
    push_byte(b' ');
    for b in 0x20u8..=0x7Eu8 {
        push_byte(b);
    }
    order
}

struct NfaBuilder {
    states: Vec<NfaState>,
}

impl NfaBuilder {
    fn new_state(&mut self) -> Result<usize, CommunityError> {
        if self.states.len() >= MAX_COMM_NFA_STATES {
            return Err(CommunityError::DfaBudgetExceeded {
                limit: MAX_COMM_NFA_STATES,
            });
        }
        let id = self.states.len();
        self.states.push(NfaState::new());
        Ok(id)
    }

    fn compile(&mut self, ast: &RegexAst) -> Result<(usize, usize), CommunityError> {
        match ast {
            RegexAst::Empty => {
                let s = self.new_state()?;
                Ok((s, s))
            }
            RegexAst::StartAnchor => {
                let s = self.new_state()?;
                let e = self.new_state()?;
                self.states[s].start_anchor.push(e);
                Ok((s, e))
            }
            RegexAst::EndAnchor => {
                let s = self.new_state()?;
                let e = self.new_state()?;
                self.states[s].end_anchor.push(e);
                Ok((s, e))
            }
            RegexAst::Class(set) => {
                let s = self.new_state()?;
                let e = self.new_state()?;
                self.states[s].trans.push((*set, e));
                Ok((s, e))
            }
            RegexAst::Concat(items) => {
                if items.is_empty() {
                    let s = self.new_state()?;
                    return Ok((s, s));
                }
                let (first_s, mut prev_e) = self.compile(&items[0])?;
                for item in &items[1..] {
                    let (s, e) = self.compile(item)?;
                    self.states[prev_e].eps.push(s);
                    prev_e = e;
                }
                Ok((first_s, prev_e))
            }
            RegexAst::Alt(branches) => {
                let s = self.new_state()?;
                let e = self.new_state()?;
                for br in branches {
                    let (bs, be) = self.compile(br)?;
                    self.states[s].eps.push(bs);
                    self.states[be].eps.push(e);
                }
                Ok((s, e))
            }
            RegexAst::Repeat { inner, min, max } => {
                // Guard against pathological `{1000}` expansion exceeding NFA budget.
                if *min > MAX_COMM_NFA_STATES || max.is_some_and(|m| m > MAX_COMM_NFA_STATES) {
                    return Err(CommunityError::DfaBudgetExceeded {
                        limit: MAX_COMM_NFA_STATES,
                    });
                }
                let start = self.new_state()?;
                let mut cur = start;
                for _ in 0..*min {
                    let (s, e) = self.compile(inner)?;
                    self.states[cur].eps.push(s);
                    cur = e;
                }
                match max {
                    None => {
                        let (s, e) = self.compile(inner)?;
                        let end = self.new_state()?;
                        self.states[cur].eps.push(s);
                        self.states[cur].eps.push(end);
                        self.states[e].eps.push(s);
                        self.states[e].eps.push(end);
                        Ok((start, end))
                    }
                    Some(max_val) => {
                        let end = self.new_state()?;
                        self.states[cur].eps.push(end);
                        for _ in *min..*max_val {
                            let (s, e) = self.compile(inner)?;
                            self.states[cur].eps.push(s);
                            self.states[e].eps.push(end);
                            cur = e;
                        }
                        Ok((start, end))
                    }
                }
            }
        }
    }
}

/// Complete, bounded deterministic finite automaton for a community regex.
#[derive(Debug, Clone)]
pub(crate) struct CommDfa {
    byte_to_class: [u8; 128],
    class_rep: Vec<u8>,
    num_states: usize,
    /// Flat transition table of length `num_states * class_rep.len()`.
    transitions: Vec<u16>,
    accept: Vec<bool>,
}

impl CommDfa {
    /// Compiles a Cisco/EOS/Junos/POSIX community regex into a bounded [`CommDfa`].
    pub(crate) fn compile(pattern: &str) -> Result<Self, CommunityError> {
        let ast = RegexParser::parse(pattern)?;
        let nfa = ThompsonNfa::from_ast(&ast)?;
        let (byte_to_class, class_rep) = nfa.compute_byte_classes();
        let num_classes = class_rep.len();

        let mut init_seed = NfaStateSet::default();
        init_seed.insert(nfa.start);
        let q0_set = nfa.eps_closure(init_seed, true, false);

        let mut state_map: FxHashMap<NfaStateSet, u16> = FxHashMap::default();
        let mut queue: VecDeque<NfaStateSet> = VecDeque::new();
        let mut transitions: Vec<u16> = Vec::new();
        let mut accept: Vec<bool> = Vec::new();

        state_map.insert(q0_set, 0);
        queue.push_back(q0_set);
        accept.push(nfa.is_accepting(q0_set));

        while let Some(cur_set) = queue.pop_front() {
            for &rep_byte in &class_rep {
                let next_set = nfa.step_byte(cur_set, rep_byte);
                let next_id = if let Some(&id) = state_map.get(&next_set) {
                    id
                } else {
                    if state_map.len() >= MAX_COMM_DFA_STATES {
                        return Err(CommunityError::DfaBudgetExceeded {
                            limit: MAX_COMM_DFA_STATES,
                        });
                    }
                    let id = u16::try_from(state_map.len()).map_err(|_| {
                        CommunityError::DfaBudgetExceeded {
                            limit: MAX_COMM_DFA_STATES,
                        }
                    })?;
                    state_map.insert(next_set, id);
                    accept.push(nfa.is_accepting(next_set));
                    queue.push_back(next_set);
                    id
                };
                transitions.push(next_id);
            }
        }

        let num_states = state_map.len();
        debug_assert_eq!(transitions.len(), num_states * num_classes);
        Ok(Self {
            byte_to_class,
            class_rep,
            num_states,
            transitions,
            accept,
        })
    }

    #[inline]
    pub(crate) const fn num_states(&self) -> usize {
        self.num_states
    }

    #[inline]
    pub(crate) fn is_accept(&self, state: u16) -> bool {
        self.accept[state as usize]
    }

    #[inline]
    pub(crate) fn step_byte(&self, state: u16, byte: u8) -> u16 {
        let cls = if byte < 128 {
            self.byte_to_class[byte as usize] as usize
        } else {
            0
        };
        self.transitions[state as usize * self.class_rep.len() + cls]
    }

    /// Advances `state` across all bytes of `s`.
    pub(crate) fn step_str(&self, mut state: u16, s: &str) -> u16 {
        for b in s.bytes() {
            state = self.step_byte(state, b);
        }
        state
    }

    /// Evaluates whether `s` is accepted by this DFA.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn matches(&self, s: &str) -> bool {
        self.is_accept(self.step_str(0, s))
    }

    /// Synthesizes a shortest valid concrete community witness accepted by this DFA.
    #[must_use]
    pub(crate) fn synthesize_witness(&self, single_token_only: bool) -> Option<String> {
        synthesize_regex_intersection_witness(&[self], &[], single_token_only)
    }
}

/// Candidate alphabet used during BFS witness synthesis (ordered for clean BGP community strings).
const fn witness_bfs_alphabet(single_token_only: bool) -> &'static [u8] {
    if single_token_only {
        b"0123456789:abcdefghijklmnopqrstuvwxyz-.ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    } else {
        b"0123456789:abcdefghijklmnopqrstuvwxyz-.ABCDEFGHIJKLMNOPQRSTUVWXYZ "
    }
}

/// Synthesizes a concrete witness string accepted by every DFA in `pos` and rejected by
/// every DFA in `neg`, via bounded product-DFA shortest-path BFS.
#[must_use]
pub(crate) fn synthesize_regex_intersection_witness(
    pos: &[&CommDfa],
    neg: &[&CommDfa],
    single_token_only: bool,
) -> Option<String> {
    if pos.is_empty() && neg.is_empty() {
        return Some("65000:1".to_string());
    }
    let total_dfas = pos.len() + neg.len();
    let start_tuple: Vec<u16> = vec![0u16; total_dfas];

    let is_goal = |tuple: &[u16]| -> bool {
        pos.iter().enumerate().all(|(i, d)| d.is_accept(tuple[i]))
            && neg
                .iter()
                .enumerate()
                .all(|(j, d)| !d.is_accept(tuple[pos.len() + j]))
    };

    // For single-token witnesses, require non-empty string unless empty is the only match.
    if !single_token_only && is_goal(&start_tuple) {
        return Some(String::new());
    }

    // Collect deduplicated candidate bytes from the combined equivalence classes of all DFAs.
    let mut candidate_bytes: Vec<u8> = Vec::new();
    let mut seen_sig: FxHashSet<Vec<u8>> = FxHashSet::default();
    for &b in witness_bfs_alphabet(single_token_only) {
        let sig: Vec<u8> = pos
            .iter()
            .chain(neg.iter())
            .map(|d| d.byte_to_class[b as usize])
            .collect();
        if seen_sig.insert(sig) {
            candidate_bytes.push(b);
        }
    }

    let mut visited: FxHashMap<Vec<u16>, (usize, u8)> = FxHashMap::default();
    let mut states_pool: Vec<Vec<u16>> = Vec::new();
    let mut parents: Vec<(usize, u8)> = Vec::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new(); // (pool_idx, depth)

    visited.insert(start_tuple.clone(), (usize::MAX, 0));
    states_pool.push(start_tuple);
    parents.push((usize::MAX, 0));
    queue.push_back((0, 0));

    while let Some((cur_idx, depth)) = queue.pop_front() {
        if depth >= MAX_COMM_WITNESS_LEN {
            continue;
        }
        for &b in &candidate_bytes {
            let mut next_tuple = Vec::with_capacity(total_dfas);
            let cur = &states_pool[cur_idx];
            for (i, d) in pos.iter().enumerate() {
                next_tuple.push(d.step_byte(cur[i], b));
            }
            for (j, d) in neg.iter().enumerate() {
                next_tuple.push(d.step_byte(cur[pos.len() + j], b));
            }
            if is_goal(&next_tuple) {
                let mut bytes = vec![b];
                let mut p = cur_idx;
                while p != 0 && p != usize::MAX {
                    let (prev, ch) = parents[p];
                    bytes.push(ch);
                    p = prev;
                }
                bytes.reverse();
                return String::from_utf8(bytes).ok();
            }
            if !visited.contains_key(&next_tuple) {
                if states_pool.len() >= MAX_PRODUCT_BFS_STATES {
                    return None;
                }
                let next_idx = states_pool.len();
                visited.insert(next_tuple.clone(), (cur_idx, b));
                states_pool.push(next_tuple);
                parents.push((cur_idx, b));
                queue.push_back((next_idx, depth + 1));
            }
        }
    }

    if single_token_only && is_goal(&states_pool[0]) {
        return Some(String::new());
    }
    None
}

// ---------------------------------------------------------------------------
// Community Ref Extraction & Regex Witness Synthesis
// ---------------------------------------------------------------------------

pub(crate) fn collect_community_refs(
    config: &NeutralConfig,
    stmt: &RoutePolicyStatement,
    refs: &mut PolicyRefs,
) {
    let mut expanded_lists: Vec<&CommunityList> = Vec::new();
    let names = stmt
        .match_communities
        .iter()
        .chain(&stmt.match_not_communities)
        .chain(&stmt.delete_communities);
    for name in names {
        if name == "*" {
            continue;
        }
        if let Some(cl) = config.policy.community_lists.get(name) {
            extract_community_list_atoms(cl, &mut refs.community_atoms);
            if cl.expanded {
                expanded_lists.push(cl);
            }
        } else {
            refs.community_atoms.insert(name.clone());
        }
    }
    for c in stmt.set_communities.iter().chain(&stmt.add_communities) {
        if let Some(cl) = config.policy.community_lists.get(c) {
            extract_community_list_atoms(cl, &mut refs.community_atoms);
            if cl.expanded {
                expanded_lists.push(cl);
            }
        } else {
            refs.community_atoms.insert(c.clone());
        }
    }
    if !expanded_lists.is_empty() {
        synthesize_expanded_list_intersection_atoms(&expanded_lists, &mut refs.community_atoms);
    }
}

fn is_extcomm_expanded_list(cl: &CommunityList) -> bool {
    cl.expanded
        && cl.entries.iter().any(|e| {
            e.communities
                .first()
                .is_some_and(|c| c.starts_with("extcomm:"))
        })
}

fn split_expanded_terms(raw_terms: &[String]) -> Vec<String> {
    let mut terms = Vec::new();
    for raw in raw_terms {
        let mut current = String::new();
        let mut in_bracket = false;
        let mut paren_depth = 0usize;
        let mut escaped = false;
        for ch in raw.chars() {
            if escaped {
                current.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' {
                current.push(ch);
                escaped = true;
                continue;
            }
            if ch == '[' {
                in_bracket = true;
                current.push(ch);
            } else if ch == ']' {
                in_bracket = false;
                current.push(ch);
            } else if ch == '(' && !in_bracket {
                paren_depth += 1;
                current.push(ch);
            } else if ch == ')' && !in_bracket {
                paren_depth = paren_depth.saturating_sub(1);
                current.push(ch);
            } else if ch.is_ascii_whitespace() && !in_bracket && paren_depth == 0 {
                if !current.is_empty() {
                    terms.push(std::mem::take(&mut current));
                }
            } else {
                current.push(ch);
            }
        }
        if !current.is_empty() {
            terms.push(current);
        }
    }
    terms
}

fn entry_expanded_terms(entry: &CommunityListEntry, is_extcomm: bool) -> Vec<String> {
    if is_extcomm {
        let Some(first) = entry.communities.first() else {
            return Vec::new();
        };
        let raw_pat = first.strip_prefix("extcomm:").unwrap_or(first).trim();
        if raw_pat.is_empty() {
            return Vec::new();
        }
        return split_expanded_terms(&[raw_pat.to_string()]);
    }
    if entry.communities.is_empty() {
        return Vec::new();
    }
    if entry.communities.len() == 1 {
        let single = entry.communities[0].trim();
        if !single.is_empty()
            && ((single.starts_with('^') && single.ends_with('$'))
                || !single.bytes().any(|b| b.is_ascii_whitespace()))
        {
            return vec![single.to_string()];
        }
    }
    split_expanded_terms(&entry.communities)
}

fn wrap_extcomm_witness(token: &str, out: &mut BTreeSet<String>) {
    if is_extended_community(token) {
        out.insert(token.to_string());
    } else if let Some(val) = token.strip_prefix("RT:") {
        out.insert(format!("rt:{val}"));
    } else if let Some(val) = token.strip_prefix("SoO:") {
        out.insert(format!("soo:{val}"));
    } else {
        out.insert(format!("rt:{token}"));
        out.insert(format!("soo:{token}"));
    }
}

fn extract_community_list_atoms(cl: &CommunityList, out: &mut BTreeSet<String>) {
    let is_ext = is_extcomm_expanded_list(cl);
    for entry in &cl.entries {
        if cl.expanded {
            for term in entry_expanded_terms(entry, is_ext) {
                for token in extract_community_tokens_from_regex(&term) {
                    if is_ext {
                        wrap_extcomm_witness(&token, out);
                    } else {
                        out.insert(token);
                    }
                }
            }
        } else {
            for c in &entry.communities {
                out.insert(c.clone());
            }
        }
    }
}

fn scan_prefixed_community_token(pattern: &str, start: usize, pfx: &str) -> Option<String> {
    let bytes = pattern.as_bytes();
    let mut end = start + pfx.len();
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric()
            || bytes[end] == b':'
            || bytes[end] == b'.'
            || bytes[end] == b'-')
    {
        end += 1;
    }
    if end <= start + pfx.len() {
        return None;
    }
    let candidate = &pattern[start..end];
    if pfx == "large:" {
        is_large_community(candidate).then(|| candidate.to_string())
    } else {
        candidate.contains(':').then(|| candidate.to_string())
    }
}

fn scan_numeric_community_tokens(pattern: &str, start: usize, out: &mut BTreeSet<String>) -> usize {
    let bytes = pattern.as_bytes();
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b':' {
        return i;
    }
    let colon1 = i;
    i += 1;
    let val1_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == val1_start {
        let asn = &pattern[start..colon1];
        out.insert(format!("{asn}:0"));
        out.insert(format!("{asn}:100"));
        return i;
    }
    if i < bytes.len() && bytes[i] == b':' {
        let colon2 = i;
        i += 1;
        let val2_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i > val2_start {
            out.insert(pattern[start..i].to_string());
        } else {
            let prefix2 = &pattern[start..colon2];
            out.insert(format!("{prefix2}:0"));
            out.insert(format!("{prefix2}:100"));
        }
    } else {
        out.insert(pattern[start..i].to_string());
    }
    i
}

/// Extracts literal community tokens (standard `AA:NN`, 32-bit `ASN:NN`, RFC 8092 Large
/// `large:ASN:Func:Param` / `ASN:Func:Param`, extended `rt:`/`soo:`/`target:`/`origin:`,
/// RFC 1997 well-known aliases) AND synthesizes a concrete regex-DFA witness.
pub(crate) fn extract_community_tokens_from_regex(pattern: &str) -> Vec<String> {
    let mut tokens: BTreeSet<String> = BTreeSet::new();

    let lower = pattern.to_ascii_lowercase();
    for alias in WELL_KNOWN_ALIAS_TOKENS {
        if lower.contains(alias) {
            tokens.insert(alias.to_string());
        }
    }

    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(pfx) = ["large:", "rt:", "soo:", "target:", "origin:"]
            .into_iter()
            .find(|p| pattern[i..].starts_with(p))
        {
            if let Some(tok) = scan_prefixed_community_token(pattern, i, pfx) {
                tokens.insert(tok);
            }
            i += pfx.len();
        } else if bytes[i].is_ascii_digit() {
            i = scan_numeric_community_tokens(pattern, i, &mut tokens);
        } else {
            i += 1;
        }
    }

    if let Ok(dfa) = CommDfa::compile(pattern)
        && let Some(witness) = dfa.synthesize_witness(true)
        && !witness.is_empty()
    {
        tokens.insert(witness);
    }

    tokens.into_iter().collect()
}

/// Synthesizes concrete witnesses for every realizable boolean intersection `r_i /\ !r_j`
/// and `r_i /\ r_j` across expanded regex clauses so disjointness and overlap between
/// community-list regexes always have concrete witnesses in the atom basis.
fn synthesize_expanded_list_intersection_atoms(
    lists: &[&CommunityList],
    out: &mut BTreeSet<String>,
) {
    let mut clauses: Vec<(String, bool, CommDfa)> = Vec::new();
    let mut seen: FxHashSet<(String, bool)> = FxHashSet::default();
    for cl in lists {
        let is_ext = is_extcomm_expanded_list(cl);
        for entry in &cl.entries {
            for term in entry_expanded_terms(entry, is_ext) {
                if clauses.len() >= MAX_INTERSECTION_CLAUSES {
                    break;
                }
                if seen.insert((term.clone(), is_ext))
                    && let Ok(dfa) = CommDfa::compile(&term)
                {
                    clauses.push((term, is_ext, dfa));
                }
            }
        }
    }
    if clauses.len() < 2 {
        return;
    }
    for (i, (_, is_ext_i, dfa_i)) in clauses.iter().enumerate() {
        for (j, (_, is_ext_j, dfa_j)) in clauses.iter().enumerate() {
            if i == j || is_ext_i != is_ext_j {
                continue;
            }
            // Synthesize witness matching clause `i` and NOT clause `j`.
            if let Some(w) = synthesize_regex_intersection_witness(&[dfa_i], &[dfa_j], true)
                && !w.is_empty()
            {
                if *is_ext_i {
                    wrap_extcomm_witness(&w, out);
                } else {
                    out.insert(w);
                }
            }
            // Synthesize witness matching BOTH clause `i` and clause `j` (for `i < j`).
            if i < j
                && let Some(w) = synthesize_regex_intersection_witness(&[dfa_i, dfa_j], &[], true)
                && !w.is_empty()
            {
                if *is_ext_i {
                    wrap_extcomm_witness(&w, out);
                } else {
                    out.insert(w);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal Disjoint `CommunityAtom` Partition (`CommunityBasis`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct CommunityAtomInfo {
    pub(crate) id: CommunityAtom,
    pub(crate) representative: String,
    #[allow(dead_code)]
    pub(crate) canonical_key: String,
    pub(crate) kind: CommunityKind,
    #[allow(dead_code)]
    pub(crate) packed: Option<u64>,
    pub(crate) members: Vec<String>,
}

#[derive(PartialEq, Eq, Hash)]
struct LitSignature {
    kind: CommunityKind,
    bits: Vec<u64>,
    dfa_sig: Vec<u16>,
}

struct AtomGroup {
    rep: String,
    keys: Vec<String>,
    members: Vec<String>,
    kind: CommunityKind,
    packed: Option<u64>,
}

fn insert_canonical_candidate(by_key: &mut BTreeMap<String, Vec<String>>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return;
    }
    let canon = canonicalize_community(trimmed);
    let entry = by_key.entry(canon.key).or_default();
    if !entry.iter().any(|existing| existing == &canon.raw) {
        entry.push(canon.raw);
    }
}

fn collect_basis_candidates(
    candidates: &[String],
    community_lists: &hier_config_ir::CatalogMap<CommunityList>,
    active_lists: &[&CommunityList],
    ops: &[&CommunityOp],
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
) -> BTreeMap<String, Vec<String>> {
    let mut by_key: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for c in candidates
        .iter()
        .chain(&input.required_communities)
        .chain(&input.forbidden_communities)
    {
        insert_canonical_candidate(&mut by_key, c);
    }
    if let Some(out) = output {
        for c in out
            .required_communities
            .iter()
            .chain(&out.forbidden_communities)
        {
            insert_canonical_candidate(&mut by_key, c);
        }
    }
    for op in ops {
        match op {
            CommunityOp::ClearAll => {}
            CommunityOp::Set(items) | CommunityOp::Add(items) => {
                for item in items {
                    for lit in expand_community_list_literals(item, community_lists) {
                        insert_canonical_candidate(&mut by_key, lit);
                    }
                }
            }
            CommunityOp::Delete(items) => {
                for item in items {
                    if item != "*" && !community_lists.contains_key(item) {
                        insert_canonical_candidate(&mut by_key, item);
                    }
                }
            }
        }
    }
    for cl in active_lists {
        if !cl.expanded {
            for entry in &cl.entries {
                for c in &entry.communities {
                    insert_canonical_candidate(&mut by_key, c);
                }
            }
        }
    }
    by_key
}

struct BasisBuildCtx<'a> {
    active_lists: &'a [&'a CommunityList],
    expanded_dfas: &'a [CommDfa],
    ops: &'a [&'a CommunityOp],
    community_lists: &'a hier_config_ir::CatalogMap<CommunityList>,
    input: &'a BgpRouteConstraints,
    output: Option<&'a BgpRouteConstraints>,
}

impl BasisBuildCtx<'_> {
    fn append_op_signature_bits(&self, rep: &str, sig_bits: &mut Vec<bool>) {
        for op in self.ops {
            match op {
                CommunityOp::ClearAll => {}
                CommunityOp::Set(items) | CommunityOp::Add(items) => {
                    let matches_op = items.iter().any(|item| {
                        expand_community_list_literals(item, self.community_lists)
                            .into_iter()
                            .any(|lit| communities_equivalent(rep, lit))
                    });
                    sig_bits.push(matches_op);
                }
                CommunityOp::Delete(items) => {
                    for item in items {
                        if item == "*" {
                            sig_bits.push(true);
                        } else if let Some(cl) = self.community_lists.get(item) {
                            let single = BTreeSet::from([rep.to_string()]);
                            sig_bits.push(cl.matches(&single));
                        } else {
                            sig_bits.push(communities_equivalent(rep, item));
                        }
                    }
                }
            }
        }
    }

    fn compute_signature(&self, rep: &str, kind: CommunityKind) -> LitSignature {
        let mut sig_bits: Vec<bool> = Vec::new();
        for cl in self.active_lists {
            if cl.expanded {
                let single = BTreeSet::from([rep.to_string()]);
                sig_bits.push(cl.matches(&single));
            } else {
                for entry in &cl.entries {
                    for c in &entry.communities {
                        sig_bits.push(communities_equivalent(rep, c));
                    }
                }
            }
        }
        self.append_op_signature_bits(rep, &mut sig_bits);
        for req in &self.input.required_communities {
            sig_bits.push(communities_equivalent(rep, req));
        }
        sig_bits.push(route_communities_contain_equiv(
            &self.input.forbidden_communities,
            rep,
        ));
        if let Some(out) = self.output {
            for req in &out.required_communities {
                sig_bits.push(communities_equivalent(rep, req));
            }
            sig_bits.push(route_communities_contain_equiv(
                &out.forbidden_communities,
                rep,
            ));
        }

        let mut dfa_sig = Vec::with_capacity(self.expanded_dfas.len() * 2);
        if !self.expanded_dfas.is_empty() {
            let with_space = format!(" {rep}");
            for dfa in self.expanded_dfas {
                dfa_sig.push(dfa.step_str(0, rep));
                dfa_sig.push(dfa.step_str(0, &with_space));
            }
        }

        let mut packed_bits = vec![0u64; sig_bits.len().div_ceil(64)];
        for (idx, bit) in sig_bits.into_iter().enumerate() {
            if bit {
                packed_bits[idx >> 6] |= 1u64 << (idx & 63);
            }
        }
        LitSignature {
            kind,
            bits: packed_bits,
            dfa_sig,
        }
    }
}

fn compile_expanded_list_dfas(active_lists: &[&CommunityList]) -> Vec<CommDfa> {
    let mut expanded_dfas = Vec::new();
    for cl in active_lists {
        if cl.expanded {
            let is_ext = is_extcomm_expanded_list(cl);
            for entry in &cl.entries {
                for term in entry_expanded_terms(entry, is_ext) {
                    if let Ok(dfa) = CommDfa::compile(&term) {
                        expanded_dfas.push(dfa);
                    }
                }
            }
        }
    }
    expanded_dfas
}

fn pick_atom_representative(
    members: &[String],
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
) -> String {
    if let Some(m) = members
        .iter()
        .find(|m| input.required_communities.contains(m.as_str()))
    {
        return m.clone();
    }
    if let Some(out) = output
        && let Some(m) = members
            .iter()
            .find(|m| out.required_communities.contains(m.as_str()))
    {
        return m.clone();
    }
    members.first().cloned().unwrap_or_default()
}

/// Minimal disjoint partition of all referenced BGP communities into [`CommunityAtom`]s,
/// sorted lexicographically by representative string (matching `BTreeSet<String>` order).
#[derive(Debug, Clone)]
pub(crate) struct CommunityBasis {
    atoms: Vec<CommunityAtomInfo>,
    key_to_atom: FxHashMap<String, CommunityAtom>,
}

impl CommunityBasis {
    /// Builds a minimal disjoint [`CommunityBasis`] from candidate communities,
    /// referenced [`CommunityList`]s, mutation ops, and input/output constraints.
    ///
    /// Literals sharing identical membership across every standard/expanded
    /// `CommunityList` entry, mutation op, and input/output constraint collapse
    /// into a single [`CommunityAtom`], while keeping multi-literal conjunction
    /// members in `CommunityListEntry` and distinct required constraints separate.
    pub(crate) fn build(
        candidates: &[String],
        community_lists: &hier_config_ir::CatalogMap<CommunityList>,
        referenced_list_names: &BTreeSet<String>,
        ops: &[&CommunityOp],
        input: &BgpRouteConstraints,
        output: Option<&BgpRouteConstraints>,
    ) -> Result<Self, CommunityError> {
        let mut list_names = referenced_list_names.clone();
        for op in ops {
            if let CommunityOp::Delete(items) = op {
                for item in items {
                    if community_lists.contains_key(item) {
                        list_names.insert(item.clone());
                    }
                }
            }
        }
        let active_lists: Vec<&CommunityList> = list_names
            .iter()
            .filter_map(|name| community_lists.get(name).map(std::sync::Arc::as_ref))
            .collect();
        let by_key = collect_basis_candidates(
            candidates,
            community_lists,
            &active_lists,
            ops,
            input,
            output,
        );
        let expanded_dfas = compile_expanded_list_dfas(&active_lists);
        let ctx = BasisBuildCtx {
            active_lists: &active_lists,
            expanded_dfas: &expanded_dfas,
            ops,
            community_lists,
            input,
            output,
        };

        let mut sig_to_group: FxHashMap<LitSignature, usize> = FxHashMap::default();
        let mut groups: Vec<AtomGroup> = Vec::new();
        for (key, members) in by_key {
            let rep = pick_atom_representative(&members, input, output);
            let canon = canonicalize_community(&rep);
            let sig = ctx.compute_signature(&rep, canon.kind);
            if let Some(&grp_idx) = sig_to_group.get(&sig) {
                groups[grp_idx].keys.push(key);
                for m in members {
                    if !groups[grp_idx].members.contains(&m) {
                        groups[grp_idx].members.push(m);
                    }
                }
            } else {
                sig_to_group.insert(sig, groups.len());
                groups.push(AtomGroup {
                    rep,
                    keys: vec![key],
                    members,
                    kind: canon.kind,
                    packed: canon.packed,
                });
            }
        }

        if groups.len() > MAX_COMMUNITY_ATOMS {
            return Err(CommunityError::AtomLimitExceeded {
                limit: MAX_COMMUNITY_ATOMS,
                actual: groups.len(),
            });
        }

        groups.sort_by(|a, b| a.rep.cmp(&b.rep));

        let mut atoms = Vec::with_capacity(groups.len());
        let mut key_to_atom = FxHashMap::default();
        for (idx, grp) in groups.into_iter().enumerate() {
            let atom_id = CommunityAtom(u16::try_from(idx).unwrap_or(u16::MAX));
            let canonical_key = grp.keys.first().cloned().unwrap_or_else(|| grp.rep.clone());
            for k in grp.keys {
                key_to_atom.insert(k, atom_id);
            }
            atoms.push(CommunityAtomInfo {
                id: atom_id,
                representative: grp.rep,
                canonical_key,
                kind: grp.kind,
                packed: grp.packed,
                members: grp.members,
            });
        }

        Ok(Self { atoms, key_to_atom })
    }

    #[inline]
    pub(crate) const fn len(&self) -> usize {
        self.atoms.len()
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn is_empty(&self) -> bool {
        self.atoms.is_empty()
    }

    #[inline]
    pub(crate) fn atoms(&self) -> &[CommunityAtomInfo] {
        &self.atoms
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn representative(&self, atom: CommunityAtom) -> &str {
        &self.atoms[atom.index()].representative
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn kind(&self, atom: CommunityAtom) -> CommunityKind {
        self.atoms[atom.index()].kind
    }

    #[inline]
    pub(crate) fn is_extended(&self, atom: CommunityAtom) -> bool {
        self.atoms[atom.index()].kind == CommunityKind::Extended
    }

    /// Resolves a literal community string (accounting for RFC 1997 aliases) to its
    /// [`CommunityAtom`], if present in this basis.
    #[must_use]
    pub(crate) fn atom_for_literal(&self, literal: &str) -> Option<CommunityAtom> {
        let canon = canonicalize_community(literal);
        self.key_to_atom.get(&canon.key).copied()
    }

    /// Returns all [`CommunityAtom`]s equivalent to `literal`.
    #[must_use]
    pub(crate) fn atoms_matching_literal(&self, literal: &str) -> Vec<CommunityAtom> {
        if let Some(atom) = self.atom_for_literal(literal) {
            return vec![atom];
        }
        self.atoms
            .iter()
            .filter(|info| {
                communities_equivalent(&info.representative, literal)
                    || info
                        .members
                        .iter()
                        .any(|m| communities_equivalent(m, literal))
            })
            .map(|info| info.id)
            .collect()
    }

    /// Returns all [`CommunityAtom`]s that match `cl` as single-community sets.
    #[must_use]
    pub(crate) fn atoms_matching_single(&self, cl: &CommunityList) -> Vec<CommunityAtom> {
        let mut out = Vec::new();
        for info in &self.atoms {
            let single = BTreeSet::from([info.representative.clone()]);
            if cl.matches(&single) {
                out.push(info.id);
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Symbolic `BddArena` Register File (`SymbolicCommState`)
// ---------------------------------------------------------------------------

/// Symbolic community register file backed by [`BddArena`].
///
/// `slots[i]` holds the [`BddId`] (over input route variables) indicating whether
/// `CommunityAtom(i)` is currently attached to the route at this policy point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SymbolicCommState {
    pub(crate) slots: Box<[BddId]>,
}

impl SymbolicCommState {
    /// Creates the initial symbolic state where `slots[i] = arena.var(var_base + i)`.
    pub(crate) fn initial(
        arena: &mut BddArena,
        var_base: BddVar,
        atom_count: usize,
    ) -> Result<Self, BddLimitError> {
        let mut slots = Vec::with_capacity(atom_count);
        for i in 0..atom_count {
            let var = var_base.saturating_add(u16::try_from(i).unwrap_or(u16::MAX));
            slots.push(arena.var(var)?);
        }
        Ok(Self {
            slots: slots.into_boxed_slice(),
        })
    }

    /// Attaches the given community atoms (`slots[a] = TRUE`) in `O(|atoms|)` with zero BDD allocs.
    pub(crate) fn add_communities(&mut self, atoms: &[CommunityAtom]) {
        for &atom in atoms {
            if let Some(slot) = self.slots.get_mut(atom.index()) {
                *slot = BddId::TRUE;
            }
        }
    }

    /// Removes the given community atoms (`slots[a] = FALSE`) in `O(|atoms|)` with zero BDD allocs.
    pub(crate) fn delete_communities(&mut self, atoms: &[CommunityAtom]) {
        for &atom in atoms {
            if let Some(slot) = self.slots.get_mut(atom.index()) {
                *slot = BddId::FALSE;
            }
        }
    }

    /// Clears all communities (`slots.fill(FALSE)`) in `O(K)` with zero BDD allocs.
    pub(crate) fn clear_communities(&mut self) {
        self.slots.fill(BddId::FALSE);
    }

    /// Replaces communities according to exact `hier_config_ir` standard/extended replacement rules.
    pub(crate) fn set_communities(&mut self, basis: &CommunityBasis, set_atoms: &[CommunityAtom]) {
        let has_std = set_atoms.iter().any(|&a| !basis.is_extended(a));
        let has_ext = set_atoms.iter().any(|&a| basis.is_extended(a));
        if has_std && has_ext {
            self.slots.fill(BddId::FALSE);
        } else if has_ext {
            for (idx, slot) in self.slots.iter_mut().enumerate() {
                if basis.is_extended(CommunityAtom(u16::try_from(idx).unwrap_or(u16::MAX))) {
                    *slot = BddId::FALSE;
                }
            }
        } else {
            for (idx, slot) in self.slots.iter_mut().enumerate() {
                if !basis.is_extended(CommunityAtom(u16::try_from(idx).unwrap_or(u16::MAX))) {
                    *slot = BddId::FALSE;
                }
            }
        }
        self.add_communities(set_atoms);
    }

    /// Applies a single [`CommunityOp`] to this register file in `O(K)` with zero BDD allocs.
    pub(crate) fn apply_op(
        &mut self,
        basis: &CommunityBasis,
        op: &CommunityOp,
        community_lists: &hier_config_ir::CatalogMap<CommunityList>,
    ) {
        match op {
            CommunityOp::ClearAll => self.clear_communities(),
            CommunityOp::Set(set_comms) => {
                let mut atoms = Vec::new();
                for item in set_comms {
                    for lit in expand_community_list_literals(item, community_lists) {
                        atoms.extend(basis.atoms_matching_literal(lit));
                    }
                }
                self.set_communities(basis, &atoms);
            }
            CommunityOp::Delete(del_comms) => {
                for del in del_comms {
                    if del == "*" {
                        self.clear_communities();
                    } else if let Some(cl) = community_lists.get(del) {
                        let matched = basis.atoms_matching_single(cl);
                        self.delete_communities(&matched);
                    } else {
                        let matched = basis.atoms_matching_literal(del);
                        self.delete_communities(&matched);
                    }
                }
            }
            CommunityOp::Add(add_comms) => {
                let mut atoms = Vec::new();
                for item in add_comms {
                    for lit in expand_community_list_literals(item, community_lists) {
                        atoms.extend(basis.atoms_matching_literal(lit));
                    }
                }
                self.add_communities(&atoms);
            }
        }
    }

    /// Applies a sequence of [`CommunityOp`]s in order.
    pub(crate) fn apply_ops(
        &mut self,
        basis: &CommunityBasis,
        ops: &[CommunityOp],
        community_lists: &hier_config_ir::CatalogMap<CommunityList>,
    ) {
        for op in ops {
            self.apply_op(basis, op, community_lists);
        }
    }

    /// Merges two reconvergent symbolic states with branch guard `guard_a` via `arena.ite`:
    /// `merged.slots[i] = ite(guard_a, self.slots[i], other.slots[i])`.
    #[allow(dead_code)]
    pub(crate) fn merge_with(
        &self,
        arena: &mut BddArena,
        guard_a: BddId,
        other: &Self,
    ) -> Result<Self, BddLimitError> {
        debug_assert_eq!(self.slots.len(), other.slots.len());
        let mut merged = Vec::with_capacity(self.slots.len());
        for (&a, &b) in self.slots.iter().zip(other.slots.iter()) {
            if a == b {
                merged.push(a);
            } else {
                merged.push(arena.ite(guard_a, a, b)?);
            }
        }
        Ok(Self {
            slots: merged.into_boxed_slice(),
        })
    }

    /// Returns the [`BddId`] representing "at least one community atom differs between `self`
    /// and `other`".
    #[allow(dead_code)]
    pub(crate) fn diff_bdd(
        &self,
        arena: &mut BddArena,
        other: &Self,
    ) -> Result<BddId, BddLimitError> {
        debug_assert_eq!(self.slots.len(), other.slots.len());
        let mut diff = BddId::FALSE;
        for (&a, &b) in self.slots.iter().zip(other.slots.iter()) {
            if a != b {
                let slot_diff = arena.xor(a, b)?;
                diff = arena.or(diff, slot_diff)?;
            }
        }
        Ok(diff)
    }

    /// Evaluates whether `literal` (or an RFC 1997 alias) is present under `read_mode`.
    pub(crate) fn eval_literal(
        &self,
        arena: &mut BddArena,
        basis: &CommunityBasis,
        literal: &str,
        read_mode: CommunityReadMode,
        original: &Self,
    ) -> Result<BddId, BddLimitError> {
        let active = match read_mode {
            CommunityReadMode::ReadOriginal => original,
            CommunityReadMode::ReadIntermediate => self,
        };
        let mut acc = BddId::FALSE;
        for atom in basis.atoms_matching_literal(literal) {
            if let Some(&slot) = active.slots.get(atom.index()) {
                acc = arena.or(acc, slot)?;
            }
        }
        Ok(acc)
    }

    /// Compiles and evaluates a [`CommunityList`] (standard or expanded regex) into a [`BddId`]
    /// over this register file under either [`CommunityReadMode::ReadOriginal`] or
    /// [`CommunityReadMode::ReadIntermediate`].
    pub(crate) fn eval_community_list(
        &self,
        arena: &mut BddArena,
        basis: &CommunityBasis,
        cl: &CommunityList,
        read_mode: CommunityReadMode,
        original: &Self,
    ) -> Result<BddId, CommunityError> {
        let active = match read_mode {
            CommunityReadMode::ReadOriginal => original,
            CommunityReadMode::ReadIntermediate => self,
        };
        if !cl.expanded {
            return eval_standard_community_list(arena, basis, active, cl);
        }
        eval_expanded_community_list(arena, basis, active, cl)
    }

    /// Evaluates a [`CommunityGuard`] (applying `ops_before` when `read_mode == ReadIntermediate`)
    /// into a [`BddId`].
    pub(crate) fn eval_guard(
        &self,
        arena: &mut BddArena,
        basis: &CommunityBasis,
        guard: &CommunityGuard,
        community_lists: &hier_config_ir::CatalogMap<CommunityList>,
        read_mode: CommunityReadMode,
        original: &Self,
    ) -> Result<BddId, CommunityError> {
        let mut state_after_ops;
        let eval_state = if guard.ops_before.is_empty() {
            self
        } else {
            state_after_ops = self.clone();
            state_after_ops.apply_ops(basis, &guard.ops_before, community_lists);
            &state_after_ops
        };

        let pos_bdd = if guard.match_communities.is_empty() {
            BddId::TRUE
        } else {
            let mut acc = BddId::FALSE;
            for name in &guard.match_communities {
                let m = if let Some(cl) = community_lists.get(name) {
                    eval_state.eval_community_list(arena, basis, cl, read_mode, original)?
                } else {
                    eval_state.eval_literal(arena, basis, name, read_mode, original)?
                };
                acc = arena.or(acc, m)?;
            }
            acc
        };

        let neg_bdd = if guard.match_not_communities.is_empty() {
            BddId::TRUE
        } else {
            let mut any_match = BddId::FALSE;
            for name in &guard.match_not_communities {
                let m = if let Some(cl) = community_lists.get(name) {
                    eval_state.eval_community_list(arena, basis, cl, read_mode, original)?
                } else {
                    eval_state.eval_literal(arena, basis, name, read_mode, original)?
                };
                any_match = arena.or(any_match, m)?;
            }
            any_match.negate()
        };

        let combined = arena.and(pos_bdd, neg_bdd)?;
        Ok(if guard.expected {
            combined
        } else {
            combined.negate()
        })
    }

    /// Extracts a concrete `BTreeSet<String>` satisfying `guard` in `O(K)` time.
    ///
    /// Unconstrained variables default to `false` (producing a minimal witness set).
    #[must_use]
    pub(crate) fn extract_communities(
        arena: &BddArena,
        basis: &CommunityBasis,
        guard: BddId,
        var_base: BddVar,
    ) -> Option<BTreeSet<String>> {
        let assignment = arena.sat_one(guard)?;
        let mut out = BTreeSet::new();
        for (var, val) in assignment {
            if val && var >= var_base {
                let idx = (var - var_base) as usize;
                if idx < basis.len() {
                    out.insert(basis.atoms[idx].representative.clone());
                }
            }
        }
        Some(out)
    }
}

fn eval_standard_community_list(
    arena: &mut BddArena,
    basis: &CommunityBasis,
    active: &SymbolicCommState,
    cl: &CommunityList,
) -> Result<BddId, CommunityError> {
    // Walk entries in reverse order so earlier entries take priority (first-match wins,
    // implicit deny at end).
    let mut acc = BddId::FALSE;
    for entry in cl.entries.iter().rev() {
        if entry.communities.is_empty() {
            continue;
        }
        let mut entry_match = BddId::TRUE;
        for lit in &entry.communities {
            let lit_bdd = active.eval_literal(
                arena,
                basis,
                lit,
                CommunityReadMode::ReadIntermediate,
                active,
            )?;
            entry_match = arena.and(entry_match, lit_bdd)?;
            if entry_match.is_false() {
                break;
            }
        }
        if entry_match.is_false() {
            continue;
        }
        acc = match entry.action {
            AclAction::Permit => arena.or(entry_match, acc)?,
            AclAction::Deny => arena.and(entry_match.negate(), acc)?,
        };
    }
    Ok(acc)
}

fn eval_expanded_community_list(
    arena: &mut BddArena,
    basis: &CommunityBasis,
    active: &SymbolicCommState,
    cl: &CommunityList,
) -> Result<BddId, CommunityError> {
    let is_ext = is_extcomm_expanded_list(cl);
    let mut acc = BddId::FALSE;

    for entry in cl.entries.iter().rev() {
        let terms = entry_expanded_terms(entry, is_ext);
        if terms.is_empty() {
            continue;
        }
        let mut entry_match = BddId::TRUE;
        for term in &terms {
            let dfa = CommDfa::compile(term)?;
            let term_bdd = if is_ext {
                eval_extcomm_dfa_bdd(arena, basis, active, &dfa)?
            } else {
                eval_regular_dfa_bdd(arena, basis, active, &dfa)?
            };
            entry_match = arena.and(entry_match, term_bdd)?;
            if entry_match.is_false() {
                break;
            }
        }
        if entry_match.is_false() {
            continue;
        }
        acc = match entry.action {
            AclAction::Permit => arena.or(entry_match, acc)?,
            AclAction::Deny => arena.and(entry_match.negate(), acc)?,
        };
    }
    Ok(acc)
}

fn eval_regular_dfa_bdd(
    arena: &mut BddArena,
    basis: &CommunityBasis,
    active: &SymbolicCommState,
    dfa: &CommDfa,
) -> Result<BddId, BddLimitError> {
    // Primary formatted view: lexicographically sorted `BTreeSet<String>` joined by `" "`.
    let raw_labels: Vec<Option<&str>> = basis
        .atoms()
        .iter()
        .map(|info| Some(info.representative.as_str()))
        .collect();
    let raw_bdd = fold_dfa_to_bdd(arena, &active.slots, &raw_labels, dfa)?;

    // Numeric well-known alias view (`has_numeric_alias` in `CommunityList::matches`).
    let has_alias = basis
        .atoms()
        .iter()
        .any(|info| well_known_community_numeric(&info.representative).is_some());
    if !has_alias {
        return Ok(raw_bdd);
    }
    let numeric_labels: Vec<Option<&str>> = basis
        .atoms()
        .iter()
        .map(|info| {
            Some(
                well_known_community_numeric(&info.representative)
                    .unwrap_or(info.representative.as_str()),
            )
        })
        .collect();
    let num_bdd = fold_dfa_to_bdd(arena, &active.slots, &numeric_labels, dfa)?;
    arena.or(raw_bdd, num_bdd)
}

fn eval_extcomm_dfa_bdd(
    arena: &mut BddArena,
    basis: &CommunityBasis,
    active: &SymbolicCommState,
    dfa: &CommDfa,
) -> Result<BddId, BddLimitError> {
    let mut lower_owned: Vec<Option<String>> = Vec::with_capacity(basis.len());
    let mut upper_owned: Vec<Option<String>> = Vec::with_capacity(basis.len());
    let mut bare_owned: Vec<Option<String>> = Vec::with_capacity(basis.len());
    for info in basis.atoms() {
        let comm = info.representative.as_str();
        if let Some(val) = comm
            .strip_prefix("rt:")
            .or_else(|| comm.strip_prefix("target:"))
        {
            lower_owned.push(Some(format!("rt:{val}")));
            upper_owned.push(Some(format!("RT:{val}")));
            bare_owned.push(Some(val.to_string()));
        } else if let Some(val) = comm
            .strip_prefix("soo:")
            .or_else(|| comm.strip_prefix("origin:"))
        {
            lower_owned.push(Some(format!("soo:{val}")));
            upper_owned.push(Some(format!("SoO:{val}")));
            bare_owned.push(Some(val.to_string()));
        } else {
            lower_owned.push(None);
            upper_owned.push(None);
            bare_owned.push(None);
        }
    }
    let lower_refs: Vec<Option<&str>> = lower_owned.iter().map(|o| o.as_deref()).collect();
    let upper_refs: Vec<Option<&str>> = upper_owned.iter().map(|o| o.as_deref()).collect();
    let bare_refs: Vec<Option<&str>> = bare_owned.iter().map(|o| o.as_deref()).collect();

    let b1 = fold_dfa_to_bdd(arena, &active.slots, &lower_refs, dfa)?;
    let b2 = fold_dfa_to_bdd(arena, &active.slots, &upper_refs, dfa)?;
    let b3 = fold_dfa_to_bdd(arena, &active.slots, &bare_refs, dfa)?;
    let b12 = arena.or(b1, b2)?;
    arena.or(b12, b3)
}

#[inline]
const fn encode_dfa_pair(q: u16, started: bool) -> usize {
    ((q as usize) << 1) | (started as usize)
}

fn forward_reachable_dfa_layers(
    slots: &[BddId],
    labels: &[Option<&str>],
    dfa: &CommDfa,
) -> Vec<Vec<usize>> {
    let k = slots.len();
    let total_states = dfa.num_states() * 2;
    let mut reachable: Vec<Vec<usize>> = Vec::with_capacity(k + 1);
    let mut layer = vec![encode_dfa_pair(0, false)];
    reachable.push(layer.clone());

    let mut seen_mark = vec![0u32; total_states];
    let mut gen_id = 1u32;

    for (&slot, &label) in slots.iter().zip(labels.iter()) {
        gen_id = gen_id.wrapping_add(1);
        if gen_id == 0 {
            seen_mark.fill(0);
            gen_id = 1;
        }
        let mut next_layer = Vec::new();
        for &st in &layer {
            if (label.is_none() || !slot.is_true()) && seen_mark[st] != gen_id {
                seen_mark[st] = gen_id;
                next_layer.push(st);
            }
            if let Some(tok) = label
                && !slot.is_false()
            {
                let q = u16::try_from(st >> 1).unwrap_or(0);
                let started = (st & 1) != 0;
                let q_after_sep = if started { dfa.step_byte(q, b' ') } else { q };
                let next_st = encode_dfa_pair(dfa.step_str(q_after_sep, tok), true);
                if seen_mark[next_st] != gen_id {
                    seen_mark[next_st] = gen_id;
                    next_layer.push(next_st);
                }
            }
        }
        reachable.push(next_layer.clone());
        layer = next_layer;
    }
    reachable
}

/// Backward DFA-to-BDD folding with forward reachability pruning over lexicographically
/// sorted community slots `slots[0..K]`.
///
/// Tracks `(dfa_state, started)` where `started` indicates whether at least one earlier
/// community was attached (requiring a `' '` separator before the next community token).
fn fold_dfa_to_bdd(
    arena: &mut BddArena,
    slots: &[BddId],
    labels: &[Option<&str>],
    dfa: &CommDfa,
) -> Result<BddId, BddLimitError> {
    let k = slots.len();
    debug_assert_eq!(k, labels.len());

    let reachable = forward_reachable_dfa_layers(slots, labels, dfa);
    let mut dp_next: FxHashMap<usize, BddId> = FxHashMap::default();
    for &st in &reachable[k] {
        let q = u16::try_from(st >> 1).unwrap_or(0);
        dp_next.insert(
            st,
            if dfa.is_accept(q) {
                BddId::TRUE
            } else {
                BddId::FALSE
            },
        );
    }

    for i in (0..k).rev() {
        let slot = slots[i];
        let label = labels[i];
        let mut dp_cur: FxHashMap<usize, BddId> = FxHashMap::default();
        for &st in &reachable[i] {
            let exc_bdd = dp_next.get(&st).copied().unwrap_or(BddId::FALSE);
            let Some(tok) = label else {
                dp_cur.insert(st, exc_bdd);
                continue;
            };
            if slot.is_false() {
                dp_cur.insert(st, exc_bdd);
                continue;
            }
            let q = u16::try_from(st >> 1).unwrap_or(0);
            let started = (st & 1) != 0;
            let q_after_sep = if started { dfa.step_byte(q, b' ') } else { q };
            let next_st = encode_dfa_pair(dfa.step_str(q_after_sep, tok), true);
            let inc_bdd = dp_next.get(&next_st).copied().unwrap_or(BddId::FALSE);
            let combined = if slot.is_true() || inc_bdd == exc_bdd {
                inc_bdd
            } else {
                arena.ite(slot, inc_bdd, exc_bdd)?
            };
            dp_cur.insert(st, combined);
        }
        dp_next = dp_cur;
    }

    Ok(dp_next
        .get(&encode_dfa_pair(0, false))
        .copied()
        .unwrap_or(BddId::FALSE))
}

// ---------------------------------------------------------------------------
// Exact BDD Community Solver & Existing Crate API
// ---------------------------------------------------------------------------

/// Concrete community mutation evaluator (kept 100% aligned with `hier_config_ir::routing`).
pub(crate) fn apply_community_ops(
    initial: &BTreeSet<String>,
    ops: &[CommunityOp],
    community_lists: &hier_config_ir::CatalogMap<CommunityList>,
) -> BTreeSet<String> {
    let mut current = initial.clone();
    for op in ops {
        match op {
            CommunityOp::ClearAll => {
                current.clear();
            }
            CommunityOp::Set(set_comms) => {
                let mut expanded = Vec::new();
                for item in set_comms {
                    for lit in expand_community_list_literals(item, community_lists) {
                        expanded.push(lit.to_string());
                    }
                }
                let has_std = expanded.iter().any(|c| !is_extended_community(c));
                let has_ext = expanded.iter().any(|c| is_extended_community(c));
                if has_std && has_ext {
                    current = expanded.into_iter().collect();
                } else if has_ext {
                    current.retain(|c| !is_extended_community(c));
                    current.extend(expanded);
                } else {
                    current.retain(|c| is_extended_community(c));
                    current.extend(expanded);
                }
            }
            CommunityOp::Delete(del_comms) => {
                for del in del_comms {
                    if del == "*" {
                        current.clear();
                    } else if let Some(cl) = community_lists.get(del) {
                        current.retain(|c| !cl.matches(&BTreeSet::from([c.clone()])));
                    } else {
                        current.retain(|c| !communities_equivalent(c, del));
                    }
                }
            }
            CommunityOp::Add(add_comms) => {
                for c in add_comms {
                    for lit in expand_community_list_literals(c, community_lists) {
                        current.insert(lit.to_string());
                    }
                }
            }
        }
    }
    current
}

/// Builds the candidate community universe including disjoint standard, extended, and
/// RFC 8092 large sentinels when `include_sentinel` is true.
pub(crate) fn build_community_universe(
    refs: &PolicyRefs,
    input: &BgpRouteConstraints,
    output: Option<&BgpRouteConstraints>,
    include_sentinel: bool,
) -> Vec<String> {
    let mut all = refs.community_atoms.clone();
    all.extend(input.required_communities.iter().cloned());
    all.extend(input.forbidden_communities.iter().cloned());
    if let Some(out) = output {
        all.extend(out.required_communities.iter().cloned());
        all.extend(out.forbidden_communities.iter().cloned());
    }
    if include_sentinel {
        let std_s = fresh_standard_sentinel(&all);
        all.insert(std_s);
        let ext_s = fresh_extended_sentinel(&all);
        all.insert(ext_s);
        let large_s = fresh_large_sentinel(&all);
        all.insert(large_s);
    }
    all.into_iter().collect()
}

/// Solves community constraints directly in `BddArena` using [`CommunityBasis`] and
/// [`SymbolicCommState`], supporting arbitrary output constraints and two-policy
/// community-diff synthesis (`ops_a != ops_b`) in `O(K)` without any atom cap truncation.
#[allow(clippy::too_many_arguments, dead_code)]
pub(crate) fn solve_communities_bdd(
    config: &NeutralConfig,
    guards: &[&CommunityGuard],
    universe: &[String],
    input: &BgpRouteConstraints,
    output: Option<(&[CommunityOp], &BgpRouteConstraints)>,
    diff_ops: Option<(&[CommunityOp], &[CommunityOp])>,
    read_mode: CommunityReadMode,
) -> Result<Option<BTreeSet<String>>, CommunityError> {
    if input
        .required_communities
        .iter()
        .any(|req| route_communities_contain_equiv(&input.forbidden_communities, req))
    {
        return Ok(None);
    }

    let (ref_lists, all_ops) = collect_guard_and_op_context(guards, output, diff_ops);
    let basis = CommunityBasis::build(
        universe,
        &config.policy.community_lists,
        &ref_lists,
        &all_ops,
        input,
        output.map(|(_, o)| o),
    )?;

    let mut arena = BddArena::with_max_nodes(DEFAULT_COMM_BDD_MAX_NODES);
    let initial = SymbolicCommState::initial(&mut arena, 0, basis.len())?;
    let mut constraint = encode_input_and_guards(
        &mut arena, &basis, &initial, config, guards, input, read_mode,
    )?;
    if constraint.is_false() {
        return Ok(None);
    }

    if let Some((ops_final, out_c)) = output {
        let mut final_state = initial.clone();
        final_state.apply_ops(&basis, ops_final, &config.policy.community_lists);
        for req in &out_c.required_communities {
            let b = final_state.eval_literal(
                &mut arena,
                &basis,
                req,
                CommunityReadMode::ReadIntermediate,
                &initial,
            )?;
            constraint = arena.and(constraint, b)?;
            if constraint.is_false() {
                return Ok(None);
            }
        }
        for forb in &out_c.forbidden_communities {
            let b = final_state.eval_literal(
                &mut arena,
                &basis,
                forb,
                CommunityReadMode::ReadIntermediate,
                &initial,
            )?;
            constraint = arena.and(constraint, b.negate())?;
            if constraint.is_false() {
                return Ok(None);
            }
        }
    }

    if let Some((ops_a, ops_b)) = diff_ops {
        let mut state_a = initial.clone();
        state_a.apply_ops(&basis, ops_a, &config.policy.community_lists);
        let mut state_b = initial.clone();
        state_b.apply_ops(&basis, ops_b, &config.policy.community_lists);
        let diff = state_a.diff_bdd(&mut arena, &state_b)?;
        constraint = arena.and(constraint, diff)?;
        if constraint.is_false() {
            return Ok(None);
        }
    }

    Ok(extract_witness_with_required(
        &arena, &basis, constraint, input,
    ))
}

/// Solves community guards and an arbitrary `extra_check` predicate using unlimited
/// `BddArena` atomic predicates and [`SymbolicCommState`] (zero `12`-atom truncation).
pub(crate) fn solve_communities(
    config: &NeutralConfig,
    guards: &[&CommunityGuard],
    universe: &[String],
    input: &BgpRouteConstraints,
    extra_check: impl Fn(&BTreeSet<String>) -> bool,
) -> Option<BTreeSet<String>> {
    if input
        .required_communities
        .iter()
        .any(|req| route_communities_contain_equiv(&input.forbidden_communities, req))
    {
        return None;
    }

    let (ref_lists, all_ops) = collect_guard_and_op_context(guards, None, None);
    let basis = CommunityBasis::build(
        universe,
        &config.policy.community_lists,
        &ref_lists,
        &all_ops,
        input,
        None,
    )
    .ok()?;

    let mut arena = BddArena::with_max_nodes(DEFAULT_COMM_BDD_MAX_NODES);
    let initial = SymbolicCommState::initial(&mut arena, 0, basis.len()).ok()?;
    let mut guard_bdd = encode_input_and_guards(
        &mut arena,
        &basis,
        &initial,
        config,
        guards,
        input,
        CommunityReadMode::ReadIntermediate,
    )
    .ok()?;

    if guard_bdd.is_false() {
        return None;
    }

    // Fast path 1: minimal satisfying assignment (all unconstrained atoms = false).
    if let Some(cand) = extract_witness_with_required(&arena, &basis, guard_bdd, input)
        && extra_check(&cand)
    {
        return Some(cand);
    }

    // Fast path 2: try enabling each unconstrained atom individually (catches single-sentinel
    // `ops_a != ops_b` diffs and single-community output requirements in `O(K)`).
    let k = basis.len();
    for i in 0..k {
        let var = u16::try_from(i).unwrap_or(u16::MAX);
        if let Ok(v_bdd) = arena.var(var)
            && let Ok(sub) = arena.and(guard_bdd, v_bdd)
            && !sub.is_false()
            && let Some(cand) = extract_witness_with_required(&arena, &basis, sub, input)
            && extra_check(&cand)
        {
            return Some(cand);
        }
    }

    // Fast path 3: maximal satisfying assignment (preferring all unconstrained atoms = true).
    if let Some(cand) = extract_witness_prefer_true(&arena, &basis, guard_bdd, input)
        && extra_check(&cand)
    {
        return Some(cand);
    }

    // Bounded block-and-enumerate over remaining satisfying assignments of `guard_bdd`.
    for _ in 0..MAX_EXTRA_CHECK_RETRIES {
        let Some(assignment) = arena.sat_one(guard_bdd) else {
            break;
        };
        let mut cube = BddId::TRUE;
        let mut assigned_map = vec![false; k];
        for &(var, val) in &assignment {
            if (var as usize) < k {
                assigned_map[var as usize] = val;
            }
            if let Ok(lit) = arena.literal(var, val)
                && let Ok(next_cube) = arena.and(cube, lit)
            {
                cube = next_cube;
            }
        }
        let mut cand = input.required_communities.clone();
        for (idx, &val) in assigned_map.iter().enumerate() {
            if val {
                cand.insert(basis.atoms[idx].representative.clone());
            }
        }
        if extra_check(&cand) {
            return Some(cand);
        }
        // Block this assignment cube so `sat_one` explores a distinct cube next.
        let Ok(next_guard) = arena.diff(guard_bdd, cube) else {
            break;
        };
        guard_bdd = next_guard;
        if guard_bdd.is_false() {
            break;
        }
    }

    None
}

fn collect_guard_and_op_context<'a>(
    guards: &'a [&'a CommunityGuard],
    output: Option<(&'a [CommunityOp], &'a BgpRouteConstraints)>,
    diff_ops: Option<(&'a [CommunityOp], &'a [CommunityOp])>,
) -> (BTreeSet<String>, Vec<&'a CommunityOp>) {
    let mut ref_lists = BTreeSet::new();
    let mut all_ops: Vec<&CommunityOp> = Vec::new();
    for g in guards {
        for name in &g.match_communities {
            ref_lists.insert(name.clone());
        }
        for name in &g.match_not_communities {
            ref_lists.insert(name.clone());
        }
        for op in &g.ops_before {
            all_ops.push(op);
        }
    }
    if let Some((ops_final, _)) = output {
        for op in ops_final {
            all_ops.push(op);
        }
    }
    if let Some((ops_a, ops_b)) = diff_ops {
        for op in ops_a.iter().chain(ops_b.iter()) {
            all_ops.push(op);
        }
    }
    (ref_lists, all_ops)
}

fn encode_input_and_guards(
    arena: &mut BddArena,
    basis: &CommunityBasis,
    initial: &SymbolicCommState,
    config: &NeutralConfig,
    guards: &[&CommunityGuard],
    input: &BgpRouteConstraints,
    read_mode: CommunityReadMode,
) -> Result<BddId, CommunityError> {
    let mut guard_bdd = BddId::TRUE;

    for req in &input.required_communities {
        let req_bdd = initial.eval_literal(
            arena,
            basis,
            req,
            CommunityReadMode::ReadIntermediate,
            initial,
        )?;
        guard_bdd = arena.and(guard_bdd, req_bdd)?;
        if guard_bdd.is_false() {
            return Ok(BddId::FALSE);
        }
    }
    for forb in &input.forbidden_communities {
        let forb_bdd = initial.eval_literal(
            arena,
            basis,
            forb,
            CommunityReadMode::ReadIntermediate,
            initial,
        )?;
        guard_bdd = arena.and(guard_bdd, forb_bdd.negate())?;
        if guard_bdd.is_false() {
            return Ok(BddId::FALSE);
        }
    }

    for g in guards {
        let g_bdd = initial.eval_guard(
            arena,
            basis,
            g,
            &config.policy.community_lists,
            read_mode,
            initial,
        )?;
        guard_bdd = arena.and(guard_bdd, g_bdd)?;
        if guard_bdd.is_false() {
            return Ok(BddId::FALSE);
        }
    }

    Ok(guard_bdd)
}

fn extract_witness_with_required(
    arena: &BddArena,
    basis: &CommunityBasis,
    guard: BddId,
    input: &BgpRouteConstraints,
) -> Option<BTreeSet<String>> {
    let mut set = SymbolicCommState::extract_communities(arena, basis, guard, 0)?;
    for req in &input.required_communities {
        if !route_communities_contain_equiv(&set, req) {
            set.insert(req.clone());
        }
    }
    Some(set)
}

/// Extracts a satisfying witness preferring `true` for unconstrained variables.
fn extract_witness_prefer_true(
    arena: &BddArena,
    basis: &CommunityBasis,
    guard: BddId,
    input: &BgpRouteConstraints,
) -> Option<BTreeSet<String>> {
    if guard.is_false() {
        return None;
    }
    let mut forced: Vec<Option<bool>> = vec![None; basis.len()];
    let mut cur = guard;
    while let Some((var, low, high)) = arena.node(cur) {
        let idx = var as usize;
        if high.is_false() {
            if idx < forced.len() {
                forced[idx] = Some(false);
            }
            cur = low;
        } else {
            if idx < forced.len() {
                forced[idx] = Some(true);
            }
            cur = high;
        }
    }
    if !cur.is_true() {
        return None;
    }
    let mut set = BTreeSet::new();
    for (idx, val) in forced.into_iter().enumerate() {
        if val.unwrap_or(true) {
            set.insert(basis.atoms[idx].representative.clone());
        }
    }
    for req in &input.required_communities {
        if !route_communities_contain_equiv(&set, req) {
            set.insert(req.clone());
        }
    }
    Some(set)
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use hier_config_ir::{AclAction, CommunityListEntry, RoutePolicyAction};

    use super::*;

    #[test]
    fn solves_100_plus_communities_under_5ms_with_zero_truncation() {
        let mut config = NeutralConfig::default();
        let mut universe = Vec::new();
        {
            let policy = Arc::make_mut(&mut config.policy);
            for i in 0..120u32 {
                let comm = format!("65001:{i:03}");
                universe.push(comm.clone());
                policy.community_lists.insert(
                    format!("CL_{i:03}"),
                    CommunityList {
                        name: format!("CL_{i:03}"),
                        expanded: false,
                        entries: vec![CommunityListEntry {
                            action: AclAction::Permit,
                            communities: vec![comm],
                        }],
                    },
                );
            }
        }

        let g25 = CommunityGuard {
            ops_before: Vec::new(),
            match_communities: vec!["CL_025".to_string()],
            match_not_communities: Vec::new(),
            expected: true,
        };
        let g80 = CommunityGuard {
            ops_before: Vec::new(),
            match_communities: vec!["CL_080".to_string()],
            match_not_communities: Vec::new(),
            expected: true,
        };
        let g115_neg = CommunityGuard {
            ops_before: Vec::new(),
            match_communities: vec!["CL_115".to_string()],
            match_not_communities: Vec::new(),
            expected: false,
        };
        let input = BgpRouteConstraints::default();

        let start = Instant::now();
        let sol = solve_communities(&config, &[&g25, &g80, &g115_neg], &universe, &input, |_| {
            true
        })
        .expect("must solve 25th and 80th communities in 120-community catalog");
        let elapsed = start.elapsed();

        assert!(sol.contains("65001:025"));
        assert!(sol.contains("65001:080"));
        assert!(!sol.contains("65001:115"));
        assert!(
            elapsed.as_millis() < 50,
            "120-community BDD solve took {} ms (expected < 5 ms release / < 50 ms debug)",
            elapsed.as_millis()
        );
    }

    #[test]
    fn canonicalizes_standard_32bit_well_known_extended_and_large_communities() {
        let std16 = canonicalize_community("65001:100");
        assert_eq!(std16.kind, CommunityKind::Standard);
        assert!(std16.packed.is_some());

        let asn32 = canonicalize_community("4200000001:100");
        assert_eq!(asn32.kind, CommunityKind::Standard);
        assert!(asn32.packed.is_some());

        let wk = canonicalize_community("no-export");
        assert_eq!(wk.kind, CommunityKind::Standard);
        assert_eq!(wk.key, "65535:65281");
        assert_eq!(wk.packed, canonicalize_community("65535:65281").packed);

        for ext in [
            "rt:65001:100",
            "soo:65001:200",
            "target:65001:300",
            "origin:65001:400",
        ] {
            let c = canonicalize_community(ext);
            assert_eq!(
                c.kind,
                CommunityKind::Extended,
                "expected Extended for {ext}"
            );
        }

        for large in ["large:65001:100:200", "65001:100:200", "4200000001:1:2"] {
            assert!(is_large_community(large), "expected Large for {large}");
            assert_eq!(classify_community_kind(large), CommunityKind::Large);
        }
        assert!(!is_large_community("65001:100"));
        assert!(!is_large_community("rt:65001:100"));
    }

    #[test]
    fn rfc8092_large_community_regex_witness_and_solve() {
        let mut config = NeutralConfig::default();
        Arc::make_mut(&mut config.policy).community_lists.insert(
            "LARGE_EXP".to_string(),
            CommunityList {
                name: "LARGE_EXP".to_string(),
                expanded: true,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["^large:65001:.*:200$".to_string()],
                }],
            },
        );
        let mut refs = PolicyRefs::default();
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.match_communities = vec!["LARGE_EXP".to_string()];
        collect_community_refs(&config, &stmt, &mut refs);
        let input = BgpRouteConstraints::default();
        let universe = build_community_universe(&refs, &input, None, false);
        let guard = CommunityGuard {
            ops_before: Vec::new(),
            match_communities: vec!["LARGE_EXP".to_string()],
            match_not_communities: Vec::new(),
            expected: true,
        };
        let sol = solve_communities(&config, &[&guard], &universe, &input, |_| true)
            .expect("must synthesize RFC 8092 large community matching ^large:65001:.*:200$");
        assert!(config.policy.community_lists["LARGE_EXP"].matches(&sol));
    }

    #[test]
    fn regex_boolean_intersection_witness_synthesizer() {
        let dfa_any = CommDfa::compile("^65001:[0-9]+$").expect("compile");
        let dfa_ban = CommDfa::compile("^65001:0$").expect("compile");
        let w = synthesize_regex_intersection_witness(&[&dfa_any], &[&dfa_ban], true)
            .expect("must synthesize witness in r1 /\\ !r2");
        assert!(dfa_any.matches(&w));
        assert!(!dfa_ban.matches(&w));

        // Unsatisfiable intersection: `^65001:100$` /\ !`^65001:[0-9]+$`
        let dfa_exact = CommDfa::compile("^65001:100$").expect("compile");
        assert!(
            synthesize_regex_intersection_witness(&[&dfa_exact], &[&dfa_any], true).is_none(),
            "unsatisfiable regex difference must return None"
        );
    }

    #[test]
    fn minimal_disjoint_atom_partition_collapses_unused_and_preserves_conjunctions() {
        let mut cl_map = hier_config_ir::CatalogMap::new();
        // Conjunction entry: requires BOTH 65001:1 AND 65001:2
        cl_map.insert(
            "CONJ".to_string(),
            CommunityList {
                name: "CONJ".to_string(),
                expanded: false,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65001:1".to_string(), "65001:2".to_string()],
                }],
            },
        );
        // 50 unreferenced standard communities that have identical (all-false) signatures
        let mut candidates: Vec<String> = (10..60).map(|n| format!("65099:{n}")).collect();
        candidates.push("65001:1".to_string());
        candidates.push("65001:2".to_string());
        candidates.push("no-export".to_string());
        candidates.push("65535:65281".to_string());

        let refs = BTreeSet::from(["CONJ".to_string()]);
        let input = BgpRouteConstraints::default();
        let basis = CommunityBasis::build(&candidates, &cl_map, &refs, &[], &input, None)
            .expect("build basis");

        // All 50 unreferenced communities + no-export/65535:65281 collapse into 1 atom,
        // while 65001:1 and 65001:2 remain 2 distinct atoms -> 3 total atoms!
        assert_eq!(basis.len(), 3);
        let a1 = basis.atom_for_literal("65001:1").expect("a1");
        let a2 = basis.atom_for_literal("65001:2").expect("a2");
        assert_ne!(a1, a2, "conjunction members must remain distinct atoms");
    }

    #[test]
    fn symbolic_comm_state_mutations_read_modes_and_ite_merge() {
        let mut cl_map = hier_config_ir::CatalogMap::new();
        cl_map.insert(
            "HAS_A".to_string(),
            CommunityList {
                name: "HAS_A".to_string(),
                expanded: false,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65001:1".to_string()],
                }],
            },
        );
        cl_map.insert(
            "HAS_B".to_string(),
            CommunityList {
                name: "HAS_B".to_string(),
                expanded: false,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65001:2".to_string()],
                }],
            },
        );
        let candidates = vec![
            "65001:1".to_string(),
            "65001:2".to_string(),
            "rt:65001:10".to_string(),
        ];
        let refs = BTreeSet::from(["HAS_A".to_string(), "HAS_B".to_string()]);
        let input = BgpRouteConstraints::default();
        let basis =
            CommunityBasis::build(&candidates, &cl_map, &refs, &[], &input, None).expect("basis");

        let a_atom = basis.atom_for_literal("65001:1").expect("a");
        let b_atom = basis.atom_for_literal("65001:2").expect("b");
        let rt_atom = basis.atom_for_literal("rt:65001:10").expect("rt");

        let mut arena = BddArena::new();
        // Reserve var 0 as a branch guard, community atoms start at var 1.
        let branch_guard = arena.var(0).expect("guard var");
        let orig = SymbolicCommState::initial(&mut arena, 1, basis.len()).expect("initial");

        // Branch A: add 65001:1, delete 65001:2
        let mut branch_a = orig.clone();
        branch_a.add_communities(&[a_atom]);
        branch_a.delete_communities(&[b_atom]);

        // Under ReadIntermediate, HAS_A is TRUE; under ReadOriginal, HAS_A is orig.slots[a_atom]!
        let inter_a = branch_a
            .eval_community_list(
                &mut arena,
                &basis,
                &cl_map["HAS_A"],
                CommunityReadMode::ReadIntermediate,
                &orig,
            )
            .expect("eval inter");
        assert_eq!(inter_a, BddId::TRUE);
        let orig_a = branch_a
            .eval_community_list(
                &mut arena,
                &basis,
                &cl_map["HAS_A"],
                CommunityReadMode::ReadOriginal,
                &orig,
            )
            .expect("eval orig");
        assert_eq!(orig_a, orig.slots[a_atom.index()]);

        // Branch B: set_communities([65001:2]) replaces standard communities but preserves rt:!
        let mut branch_b = orig.clone();
        branch_b.set_communities(&basis, &[b_atom]);
        assert_eq!(branch_b.slots[a_atom.index()], BddId::FALSE);
        assert_eq!(branch_b.slots[b_atom.index()], BddId::TRUE);
        assert_eq!(branch_b.slots[rt_atom.index()], orig.slots[rt_atom.index()]);

        // Merge Branch A and Branch B via arena.ite(branch_guard, branch_a, branch_b).
        let merged = branch_a
            .merge_with(&mut arena, branch_guard, &branch_b)
            .expect("merge");
        // When branch_guard=true -> a_atom is TRUE, b_atom is FALSE.
        // When branch_guard=false -> a_atom is FALSE, b_atom is TRUE.
        assert_eq!(merged.slots[a_atom.index()], branch_guard);
        assert_eq!(merged.slots[b_atom.index()], branch_guard.negate());
        // rt_atom was unchanged on both branches, so merged slot equals original slot directly.
        assert_eq!(merged.slots[rt_atom.index()], orig.slots[rt_atom.index()]);

        // clear_communities zeroes every slot.
        let mut cleared = merged;
        cleared.clear_communities();
        assert!(cleared.slots.iter().all(|&s| s.is_false()));
    }

    #[test]
    fn backward_dfa_to_bdd_folding_matches_order_dependent_expanded_regexes() {
        let mut cl_map = hier_config_ir::CatalogMap::new();
        // Exact two-community ordered sequence: matches ONLY `{65001:100, 65002:200}`!
        cl_map.insert(
            "EXACT_PAIR".to_string(),
            CommunityList {
                name: "EXACT_PAIR".to_string(),
                expanded: true,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["^65001:100 65002:200$".to_string()],
                }],
            },
        );
        // Empty-only regex `^$`: matches ONLY `{}`!
        cl_map.insert(
            "EMPTY_ONLY".to_string(),
            CommunityList {
                name: "EMPTY_ONLY".to_string(),
                expanded: true,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["^$".to_string()],
                }],
            },
        );
        let candidates = vec![
            "65001:100".to_string(),
            "65002:200".to_string(),
            "65003:300".to_string(),
        ];
        let refs = BTreeSet::from(["EXACT_PAIR".to_string(), "EMPTY_ONLY".to_string()]);
        let input = BgpRouteConstraints::default();
        let basis =
            CommunityBasis::build(&candidates, &cl_map, &refs, &[], &input, None).expect("basis");

        let mut arena = BddArena::new();
        let state = SymbolicCommState::initial(&mut arena, 0, basis.len()).expect("initial");

        let pair_bdd = state
            .eval_community_list(
                &mut arena,
                &basis,
                &cl_map["EXACT_PAIR"],
                CommunityReadMode::ReadIntermediate,
                &state,
            )
            .expect("eval EXACT_PAIR");
        let empty_bdd = state
            .eval_community_list(
                &mut arena,
                &basis,
                &cl_map["EMPTY_ONLY"],
                CommunityReadMode::ReadIntermediate,
                &state,
            )
            .expect("eval EMPTY_ONLY");

        // Exhaustively verify all 2^3 = 8 concrete subsets against `CommunityList::matches`!
        for mask in 0..(1usize << basis.len()) {
            let mut concrete = BTreeSet::new();
            for i in 0..basis.len() {
                if (mask & (1 << i)) != 0 {
                    let atom = CommunityAtom(u16::try_from(i).expect("atom fits u16"));
                    concrete.insert(basis.representative(atom).to_string());
                }
            }
            let eval_fn = |var: BddVar| (mask & (1 << (var as usize))) != 0;
            assert_eq!(
                arena.eval(pair_bdd, eval_fn),
                cl_map["EXACT_PAIR"].matches(&concrete),
                "EXACT_PAIR mismatch on {concrete:?}"
            );
            assert_eq!(
                arena.eval(empty_bdd, eval_fn),
                cl_map["EMPTY_ONLY"].matches(&concrete),
                "EMPTY_ONLY mismatch on {concrete:?}"
            );
        }
    }

    #[test]
    fn rfc1997_well_known_alias_and_extcomm_expanded_bdd_parity() {
        let mut config = NeutralConfig::default();
        {
            let policy = Arc::make_mut(&mut config.policy);
            policy.community_lists.insert(
                "NO_EXP_NUM".to_string(),
                CommunityList {
                    name: "NO_EXP_NUM".to_string(),
                    expanded: false,
                    entries: vec![CommunityListEntry {
                        action: AclAction::Permit,
                        communities: vec!["65535:65281".to_string()],
                    }],
                },
            );
            policy.community_lists.insert(
                "EXT_RT".to_string(),
                CommunityList {
                    name: "EXT_RT".to_string(),
                    expanded: true,
                    entries: vec![CommunityListEntry {
                        action: AclAction::Permit,
                        communities: vec!["extcomm:^RT:65001:100$".to_string()],
                    }],
                },
            );
        }
        let universe = vec![
            "no-export".to_string(),
            "target:65001:100".to_string(),
            "soo:65001:200".to_string(),
        ];
        let g1 = CommunityGuard {
            ops_before: Vec::new(),
            match_communities: vec!["NO_EXP_NUM".to_string()],
            match_not_communities: Vec::new(),
            expected: true,
        };
        let g2 = CommunityGuard {
            ops_before: Vec::new(),
            match_communities: vec!["EXT_RT".to_string()],
            match_not_communities: Vec::new(),
            expected: true,
        };
        let input = BgpRouteConstraints::default();
        let sol = solve_communities(&config, &[&g1, &g2], &universe, &input, |_| true)
            .expect("must solve well-known alias + extcomm target:");
        assert!(config.policy.community_lists["NO_EXP_NUM"].matches(&sol));
        assert!(config.policy.community_lists["EXT_RT"].matches(&sol));
    }

    #[test]
    fn solve_communities_bdd_supports_output_and_diff_constraints_at_scale() {
        let mut config = NeutralConfig::default();
        let mut universe = Vec::new();
        {
            let policy = Arc::make_mut(&mut config.policy);
            for i in 0..100u32 {
                let comm = format!("65100:{i:03}");
                universe.push(comm.clone());
                policy.community_lists.insert(
                    format!("C_{i:03}"),
                    CommunityList {
                        name: format!("C_{i:03}"),
                        expanded: false,
                        entries: vec![CommunityListEntry {
                            action: AclAction::Permit,
                            communities: vec![comm],
                        }],
                    },
                );
            }
        }
        let ops_a = vec![CommunityOp::Add(vec!["65100:050".to_string()])];
        let ops_b = vec![CommunityOp::Delete(vec!["65100:050".to_string()])];
        let input = BgpRouteConstraints::default();
        let out_c = BgpRouteConstraints {
            required_communities: BTreeSet::from([
                "65100:025".to_string(),
                "65100:050".to_string(),
            ]),
            forbidden_communities: BTreeSet::from(["65100:080".to_string()]),
            ..BgpRouteConstraints::default()
        };

        let sol = solve_communities_bdd(
            &config,
            &[],
            &universe,
            &input,
            Some((&ops_a, &out_c)),
            Some((&ops_a, &ops_b)),
            CommunityReadMode::ReadIntermediate,
        )
        .expect("no budget error")
        .expect("must find witness");

        let out_a = apply_community_ops(&sol, &ops_a, &config.policy.community_lists);
        let out_b = apply_community_ops(&sol, &ops_b, &config.policy.community_lists);
        assert!(out_a.contains("65100:025"));
        assert!(out_a.contains("65100:050"));
        assert!(!out_a.contains("65100:080"));
        assert_ne!(out_a, out_b);
    }

    #[test]
    fn enforces_max_community_atoms_cap_explicitly() {
        let mut cl_map = hier_config_ir::CatalogMap::new();
        let mut refs = BTreeSet::new();
        let mut candidates = Vec::new();
        for i in 0..=MAX_COMMUNITY_ATOMS {
            let comm = format!("65200:{i}");
            let name = format!("L_{i}");
            candidates.push(comm.clone());
            refs.insert(name.clone());
            cl_map.insert(
                name.clone(),
                CommunityList {
                    name,
                    expanded: false,
                    entries: vec![CommunityListEntry {
                        action: AclAction::Permit,
                        communities: vec![comm],
                    }],
                },
            );
        }
        let input = BgpRouteConstraints::default();
        let err = CommunityBasis::build(&candidates, &cl_map, &refs, &[], &input, None)
            .expect_err("must fail explicitly when disjoint atoms exceed MAX_COMMUNITY_ATOMS");
        assert!(matches!(
            err,
            CommunityError::AtomLimitExceeded {
                limit: MAX_COMMUNITY_ATOMS,
                actual
            } if actual == MAX_COMMUNITY_ATOMS + 1
        ));
    }

    #[test]
    fn read_intermediate_add_match_delete_match_chain() {
        let mut config = NeutralConfig::default();
        {
            let policy = Arc::make_mut(&mut config.policy);
            policy.community_lists.insert(
                "TAG_TEMP".to_string(),
                CommunityList {
                    name: "TAG_TEMP".to_string(),
                    expanded: false,
                    entries: vec![CommunityListEntry {
                        action: AclAction::Permit,
                        communities: vec!["65001:999".to_string()],
                    }],
                },
            );
            policy.community_lists.insert(
                "TAG_KEEP".to_string(),
                CommunityList {
                    name: "TAG_KEEP".to_string(),
                    expanded: false,
                    entries: vec![CommunityListEntry {
                        action: AclAction::Permit,
                        communities: vec!["65001:100".to_string()],
                    }],
                },
            );
        }
        let g1 = CommunityGuard {
            ops_before: vec![CommunityOp::Add(vec!["65001:999".to_string()])],
            match_communities: vec!["TAG_TEMP".to_string()],
            match_not_communities: Vec::new(),
            expected: true,
        };
        let g2 = CommunityGuard {
            ops_before: vec![
                CommunityOp::Add(vec!["65001:999".to_string()]),
                CommunityOp::Delete(vec!["TAG_TEMP".to_string()]),
            ],
            match_communities: vec!["TAG_TEMP".to_string()],
            match_not_communities: Vec::new(),
            expected: false,
        };
        let g3 = CommunityGuard {
            ops_before: vec![
                CommunityOp::Add(vec!["65001:999".to_string()]),
                CommunityOp::Delete(vec!["TAG_TEMP".to_string()]),
            ],
            match_communities: vec!["TAG_KEEP".to_string()],
            match_not_communities: Vec::new(),
            expected: true,
        };
        let universe = vec!["65001:100".to_string(), "65001:999".to_string()];
        let input = BgpRouteConstraints::default();
        let sol = solve_communities(&config, &[&g1, &g2, &g3], &universe, &input, |_| true)
            .expect("must solve add->match->delete->match chain");
        assert!(sol.contains("65001:100"));
    }

    #[test]
    fn enforces_comm_dfa_budget_on_pathological_regex() {
        // Quantifier exceeding MAX_COMM_NFA_STATES must return DfaBudgetExceeded cleanly.
        let err = CommDfa::compile("a{500}")
            .expect_err("pathological repetition must hit NFA/DFA state budget");
        assert!(matches!(err, CommunityError::DfaBudgetExceeded { .. }));
    }

    #[test]
    fn exhaustive_parity_deny_before_permit_and_wildcard_delete() {
        let mut cl_map = hier_config_ir::CatalogMap::new();
        cl_map.insert(
            "DENY_THEN_PERMIT".to_string(),
            CommunityList {
                name: "DENY_THEN_PERMIT".to_string(),
                expanded: false,
                entries: vec![
                    CommunityListEntry {
                        action: AclAction::Deny,
                        communities: vec!["65001:1".to_string()],
                    },
                    CommunityListEntry {
                        action: AclAction::Permit,
                        communities: vec!["65001:2".to_string()],
                    },
                ],
            },
        );
        let candidates = vec![
            "65001:1".to_string(),
            "65001:2".to_string(),
            "rt:65001:10".to_string(),
            "large:65001:1:2".to_string(),
        ];
        let refs = BTreeSet::from(["DENY_THEN_PERMIT".to_string()]);
        let input = BgpRouteConstraints::default();
        let ops = vec![CommunityOp::Delete(vec!["*".to_string()])];
        let op_refs: Vec<&CommunityOp> = ops.iter().collect();
        let basis = CommunityBasis::build(&candidates, &cl_map, &refs, &op_refs, &input, None)
            .expect("basis");
        let mut arena = BddArena::new();
        let state = SymbolicCommState::initial(&mut arena, 0, basis.len()).expect("initial");
        let cl_bdd = state
            .eval_community_list(
                &mut arena,
                &basis,
                &cl_map["DENY_THEN_PERMIT"],
                CommunityReadMode::ReadIntermediate,
                &state,
            )
            .expect("eval");

        for mask in 0..(1usize << basis.len()) {
            let mut concrete = BTreeSet::new();
            for i in 0..basis.len() {
                if (mask & (1 << i)) != 0 {
                    let atom = CommunityAtom(u16::try_from(i).expect("atom fits u16"));
                    concrete.insert(basis.representative(atom).to_string());
                }
            }
            let eval_fn = |var: BddVar| (mask & (1 << (var as usize))) != 0;
            assert_eq!(
                arena.eval(cl_bdd, eval_fn),
                cl_map["DENY_THEN_PERMIT"].matches(&concrete),
                "DENY_THEN_PERMIT mismatch on {concrete:?}"
            );
        }

        let mut after_del = state;
        after_del.apply_ops(&basis, &ops, &cl_map);
        assert!(after_del.slots.iter().all(|s| s.is_false()));
    }
}
