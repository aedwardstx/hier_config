//! Batfish specifier grammar parser and 6 specifier-resolution questions.
//!
//! Supports:
//! - Exact names (`r1`, `GigabitEthernet0/0`, `192.0.2.1`, `192.0.2.0/24`, `192.0.2.1-192.0.2.5`)
//! - Bracketed node/member expressions (`r1[GigabitEthernet0/0]`, `/r.*/[/Gi.*/]`)
//! - Regular expressions (`/.*edge.*/`, `/^r[0-9]+$/`, `/(?i)edge.*/`)
//! - Function specifiers: `@enter(expr)`, `@vrf(name)`, `@role(name)`, `@in(expr)`, `@out(expr)`
//! - Set operators with standard Batfish precedence:
//!   1. Intersection `&` (highest)
//!   2. Set difference `\`
//!   3. Union `,` (lowest)
//! - Parenthesized grouping `(...)`
//!
//! Questions provided:
//! - [`ResolveNodeSpecifierQuestion`]
//! - [`ResolveInterfaceSpecifierQuestion`]
//! - [`ResolveIpSpecifierQuestion`]
//! - [`ResolveLocationSpecifierQuestion`]
//! - [`ResolveIpsOfLocationSpecifierQuestion`]
//! - [`ResolveFilterSpecifierQuestion`]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{DEFAULT_VRF, Ipv4Prefix, Ipv6Prefix, NeutralInterface};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};
use crate::questions::QuestionError;

// ---------------------------------------------------------------------------
// Specifier AST
// ---------------------------------------------------------------------------

/// Parsed Batfish specifier expression abstract syntax tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecifierExpr {
    /// Exact literal identifier, IP address, CIDR prefix, or IP range.
    Exact(String),
    /// Regular expression literal (`/pattern/`).
    Regex(String),
    /// Bracketed scoping expression (`node_expr[member_expr]`).
    Bracket {
        /// Outer (node) specifier expression.
        node: Box<Self>,
        /// Inner (interface / filter) specifier expression.
        member: Box<Self>,
    },
    /// `@enter(inner)` — interface-link (entering interface) location specifier.
    Enter(Box<Self>),
    /// `@vrf(inner)` — selects entities associated with matching VRF name(s).
    Vrf(Box<Self>),
    /// `@role(inner)` — selects entities on devices matching `device_role`.
    Role(Box<Self>),
    /// `@in(inner)` — selects ingress filters applied on matching interfaces.
    In(Box<Self>),
    /// `@out(inner)` — selects egress filters applied on matching interfaces.
    Out(Box<Self>),
    /// Set union (`lhs , rhs`).
    Union(Box<Self>, Box<Self>),
    /// Set intersection (`lhs & rhs`).
    Intersection(Box<Self>, Box<Self>),
    /// Set difference (`lhs \ rhs`).
    Difference(Box<Self>, Box<Self>),
}

/// Parses a Batfish specifier expression string into a [`SpecifierExpr`] AST.
///
/// # Errors
///
/// Returns [`QuestionError::InvalidParameter`] if the expression is empty,
/// contains an unclosed delimiter, unknown `@function`, invalid regex syntax,
/// or trailing unexpected tokens.
pub fn parse_specifier(input: &str) -> Result<SpecifierExpr, QuestionError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(QuestionError::InvalidParameter(
            "specifier expression must not be empty".to_string(),
        ));
    }
    let mut parser = SpecifierParser::new(trimmed);
    let expr = parser.parse_union()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(QuestionError::InvalidParameter(format!(
            "unexpected trailing token at byte {}: '{}'",
            parser.pos,
            &parser.src[parser.pos..]
        )));
    }
    Ok(expr)
}

struct SpecifierParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SpecifierParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_union(&mut self) -> Result<SpecifierExpr, QuestionError> {
        let mut lhs = self.parse_difference()?;
        loop {
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
                let rhs = self.parse_difference()?;
                lhs = SpecifierExpr::Union(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_difference(&mut self) -> Result<SpecifierExpr, QuestionError> {
        let mut lhs = self.parse_intersection()?;
        loop {
            self.skip_ws();
            if self.peek() == Some(b'\\') {
                self.pos += 1;
                let rhs = self.parse_intersection()?;
                lhs = SpecifierExpr::Difference(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_intersection(&mut self) -> Result<SpecifierExpr, QuestionError> {
        let mut lhs = self.parse_primary()?;
        loop {
            self.skip_ws();
            if self.peek() == Some(b'&') {
                self.pos += 1;
                let rhs = self.parse_primary()?;
                lhs = SpecifierExpr::Intersection(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_primary(&mut self) -> Result<SpecifierExpr, QuestionError> {
        self.skip_ws();
        let base = match self.peek() {
            None => {
                return Err(QuestionError::InvalidParameter(
                    "unexpected end of specifier expression".to_string(),
                ));
            }
            Some(b'(') => {
                self.pos += 1;
                let inner = self.parse_union()?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(QuestionError::InvalidParameter(
                        "unclosed '(' in specifier expression".to_string(),
                    ));
                }
                self.pos += 1;
                inner
            }
            Some(b'/') => self.parse_regex()?,
            Some(b'@') => self.parse_function()?,
            Some(_) => self.parse_exact()?,
        };

        self.skip_ws();
        if self.peek() == Some(b'[') {
            self.pos += 1;
            let member = self.parse_union()?;
            self.skip_ws();
            if self.peek() != Some(b']') {
                return Err(QuestionError::InvalidParameter(
                    "unclosed '[' in specifier expression".to_string(),
                ));
            }
            self.pos += 1;
            return Ok(SpecifierExpr::Bracket {
                node: Box::new(base),
                member: Box::new(member),
            });
        }

        Ok(base)
    }

    fn parse_regex(&mut self) -> Result<SpecifierExpr, QuestionError> {
        debug_assert_eq!(self.peek(), Some(b'/'));
        self.pos += 1;
        let mut pattern = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'\\' {
                if self.is_eof() {
                    return Err(QuestionError::InvalidParameter(
                        "dangling escape in regex literal".to_string(),
                    ));
                }
                let next = self.bytes[self.pos];
                self.pos += 1;
                if next == b'/' {
                    pattern.push('/');
                } else {
                    pattern.push('\\');
                    pattern.push(char::from(next));
                }
            } else if b == b'/' {
                // Validate regex compilation eagerly so syntax errors surface at parse time.
                let _compiled = SimpleRegex::compile(&pattern)?;
                return Ok(SpecifierExpr::Regex(pattern));
            } else {
                // Advance full UTF-8 character safely.
                let start = self.pos - 1;
                let ch = self.src[start..].chars().next().ok_or_else(|| {
                    QuestionError::InvalidParameter("invalid UTF-8 in regex literal".to_string())
                })?;
                self.pos = start + ch.len_utf8();
                pattern.push(ch);
            }
        }
        Err(QuestionError::InvalidParameter(
            "unclosed '/' regex literal in specifier expression".to_string(),
        ))
    }

    fn parse_function(&mut self) -> Result<SpecifierExpr, QuestionError> {
        debug_assert_eq!(self.peek(), Some(b'@'));
        self.pos += 1;
        let name_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let func_name = &self.src[name_start..self.pos];
        self.skip_ws();
        if self.peek() != Some(b'(') {
            return Err(QuestionError::InvalidParameter(format!(
                "expected '(' after '@{func_name}'"
            )));
        }
        self.pos += 1;
        let arg = self.parse_union()?;
        self.skip_ws();
        if self.peek() != Some(b')') {
            return Err(QuestionError::InvalidParameter(format!(
                "unclosed '(' in '@{func_name}(...)'"
            )));
        }
        self.pos += 1;

        match func_name.to_ascii_lowercase().as_str() {
            "enter" => Ok(SpecifierExpr::Enter(Box::new(arg))),
            "vrf" => Ok(SpecifierExpr::Vrf(Box::new(arg))),
            "role" => Ok(SpecifierExpr::Role(Box::new(arg))),
            "in" => Ok(SpecifierExpr::In(Box::new(arg))),
            "out" => Ok(SpecifierExpr::Out(Box::new(arg))),
            _ => Err(QuestionError::InvalidParameter(format!(
                "unknown specifier function '@{func_name}'"
            ))),
        }
    }

    fn parse_exact(&mut self) -> Result<SpecifierExpr, QuestionError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(
                b,
                b',' | b'&' | b'\\' | b'(' | b')' | b'[' | b']' | b' ' | b'\t' | b'\n' | b'\r'
            ) {
                break;
            }
            self.pos += 1;
        }
        let token = &self.src[start..self.pos];
        if token.is_empty() {
            return Err(QuestionError::InvalidParameter(format!(
                "unexpected character '{}' at byte {}",
                char::from(self.bytes[self.pos]),
                self.pos
            )));
        }
        Ok(SpecifierExpr::Exact(token.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency linear-time Thompson NFA regex engine for /pattern/
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum CharMatcher {
    Any,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        singles: Vec<char>,
    },
}

impl CharMatcher {
    fn matches(&self, ch: char, case_insensitive: bool) -> bool {
        let c = if case_insensitive {
            ch.to_ascii_lowercase()
        } else {
            ch
        };
        match self {
            Self::Any => ch != '\n',
            Self::Literal(lit) => {
                let target = if case_insensitive {
                    lit.to_ascii_lowercase()
                } else {
                    *lit
                };
                c == target
            }
            Self::Class {
                negated,
                ranges,
                singles,
            } => {
                let hit = singles.iter().any(|&s| {
                    let t = if case_insensitive {
                        s.to_ascii_lowercase()
                    } else {
                        s
                    };
                    c == t
                }) || ranges.iter().any(|&(lo, hi)| {
                    if case_insensitive {
                        let lo_l = lo.to_ascii_lowercase();
                        let hi_l = hi.to_ascii_lowercase();
                        c >= lo_l && c <= hi_l
                    } else {
                        c >= lo && c <= hi
                    }
                });
                if *negated { !hit } else { hit }
            }
        }
    }
}

#[derive(Debug, Clone)]
enum NfaState {
    Match,
    Char(CharMatcher, usize),
    Split(usize, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
}

#[derive(Debug, Clone)]
struct SimpleRegex {
    states: Vec<NfaState>,
    start: usize,
    case_insensitive: bool,
}

#[derive(Debug, Clone)]
enum RegexAst {
    Empty,
    Atom(CharMatcher),
    AnchorStart,
    AnchorEnd,
    Concat(Vec<Self>),
    Alt(Vec<Self>),
    Repeat {
        inner: Box<Self>,
        min: usize,
        max: Option<usize>,
    },
}

impl SimpleRegex {
    fn compile(raw: &str) -> Result<Self, QuestionError> {
        let (case_insensitive, pattern) = if let Some(rest) = raw.strip_prefix("(?i)") {
            (true, rest)
        } else {
            (false, raw)
        };
        let chars: Vec<char> = pattern.chars().collect();
        let mut parser = RegexParser {
            chars: &chars,
            pos: 0,
        };
        let ast = parser.parse_alt()?;
        if parser.pos < chars.len() {
            return Err(QuestionError::InvalidParameter(format!(
                "invalid regex '/{raw}/': unexpected character '{}'",
                chars[parser.pos]
            )));
        }
        let mut compiler = NfaCompiler { states: Vec::new() };
        let end = compiler.push(NfaState::Match);
        let start = compiler.compile(&ast, end);
        Ok(Self {
            states: compiler.states,
            start,
            case_insensitive,
        })
    }

    /// Full-string match (matching Batfish `Pattern.matcher(s).matches()` semantics).
    fn is_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let len = chars.len();
        let mut current = Vec::new();
        let mut visited = vec![false; self.states.len()];
        self.add_epsilon(self.start, 0, len, &mut current, &mut visited);

        for (idx, &ch) in chars.iter().enumerate() {
            let mut next = Vec::new();
            visited.fill(false);
            for &state_idx in &current {
                if let NfaState::Char(ref matcher, target) = self.states[state_idx]
                    && matcher.matches(ch, self.case_insensitive)
                {
                    self.add_epsilon(target, idx + 1, len, &mut next, &mut visited);
                }
            }
            current = next;
            if current.is_empty() {
                return false;
            }
        }

        current
            .iter()
            .any(|&s| matches!(self.states[s], NfaState::Match))
    }

    fn add_epsilon(
        &self,
        state: usize,
        pos: usize,
        len: usize,
        out: &mut Vec<usize>,
        visited: &mut [bool],
    ) {
        let mut stack = vec![state];
        while let Some(s) = stack.pop() {
            if visited[s] {
                continue;
            }
            visited[s] = true;
            match self.states[s] {
                NfaState::Split(a, b) => {
                    stack.push(b);
                    stack.push(a);
                }
                NfaState::AnchorStart(next) => {
                    if pos == 0 {
                        stack.push(next);
                    }
                }
                NfaState::AnchorEnd(next) => {
                    if pos == len {
                        stack.push(next);
                    }
                }
                NfaState::Char(..) | NfaState::Match => out.push(s),
            }
        }
    }
}

struct NfaCompiler {
    states: Vec<NfaState>,
}

impl NfaCompiler {
    fn push(&mut self, state: NfaState) -> usize {
        let idx = self.states.len();
        self.states.push(state);
        idx
    }

    fn compile(&mut self, ast: &RegexAst, next: usize) -> usize {
        match ast {
            RegexAst::Empty => next,
            RegexAst::Atom(matcher) => self.push(NfaState::Char(matcher.clone(), next)),
            RegexAst::AnchorStart => self.push(NfaState::AnchorStart(next)),
            RegexAst::AnchorEnd => self.push(NfaState::AnchorEnd(next)),
            RegexAst::Concat(items) => {
                let mut cur = next;
                for item in items.iter().rev() {
                    cur = self.compile(item, cur);
                }
                cur
            }
            RegexAst::Alt(branches) => {
                let mut iter = branches.iter().rev();
                let Some(last) = iter.next() else {
                    return next;
                };
                let mut cur = self.compile(last, next);
                for branch in iter {
                    let branch_start = self.compile(branch, next);
                    cur = self.push(NfaState::Split(branch_start, cur));
                }
                cur
            }
            RegexAst::Repeat { inner, min, max } => {
                let mut cur = match max {
                    None => {
                        let split_idx = self.push(NfaState::Split(0, next));
                        let body_start = self.compile(inner, split_idx);
                        self.states[split_idx] = NfaState::Split(body_start, next);
                        split_idx
                    }
                    Some(max_val) => {
                        let opt_count = max_val.saturating_sub(*min);
                        let mut tail = next;
                        for _ in 0..opt_count {
                            let body_start = self.compile(inner, tail);
                            tail = self.push(NfaState::Split(body_start, next));
                        }
                        tail
                    }
                };
                for _ in 0..*min {
                    cur = self.compile(inner, cur);
                }
                cur
            }
        }
    }
}

struct RegexParser<'a> {
    chars: &'a [char],
    pos: usize,
}

impl RegexParser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn parse_alt(&mut self) -> Result<RegexAst, QuestionError> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.remove(0))
        } else {
            Ok(RegexAst::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<RegexAst, QuestionError> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == ')' || ch == '|' {
                break;
            }
            items.push(self.parse_quantified()?);
        }
        match items.len() {
            0 => Ok(RegexAst::Empty),
            1 => Ok(items.remove(0)),
            _ => Ok(RegexAst::Concat(items)),
        }
    }

    fn parse_quantified(&mut self) -> Result<RegexAst, QuestionError> {
        let mut atom = self.parse_atom()?;
        while let Some(ch) = self.peek() {
            match ch {
                '*' => {
                    self.pos += 1;
                    atom = RegexAst::Repeat {
                        inner: Box::new(atom),
                        min: 0,
                        max: None,
                    };
                }
                '+' => {
                    self.pos += 1;
                    atom = RegexAst::Repeat {
                        inner: Box::new(atom),
                        min: 1,
                        max: None,
                    };
                }
                '?' => {
                    self.pos += 1;
                    atom = RegexAst::Repeat {
                        inner: Box::new(atom),
                        min: 0,
                        max: Some(1),
                    };
                }
                '{' => {
                    let (min, max) = self.parse_brace_quantifier()?;
                    atom = RegexAst::Repeat {
                        inner: Box::new(atom),
                        min,
                        max,
                    };
                }
                _ => break,
            }
        }
        Ok(atom)
    }

    fn parse_brace_quantifier(&mut self) -> Result<(usize, Option<usize>), QuestionError> {
        self.pos += 1; // consume '{'
        let min = self.parse_number()?;
        let max = if self.peek() == Some(',') {
            self.pos += 1;
            if self.peek() == Some('}') {
                None
            } else {
                let m = self.parse_number()?;
                if m < min {
                    return Err(QuestionError::InvalidParameter(
                        "invalid regex quantifier: max < min".to_string(),
                    ));
                }
                Some(m)
            }
        } else {
            Some(min)
        };
        if self.peek() != Some('}') {
            return Err(QuestionError::InvalidParameter(
                "unclosed '{' quantifier in regex".to_string(),
            ));
        }
        self.pos += 1;
        Ok((min, max))
    }

    fn parse_number(&mut self) -> Result<usize, QuestionError> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            return Err(QuestionError::InvalidParameter(
                "expected integer in regex quantifier".to_string(),
            ));
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        s.parse::<usize>().map_err(|_| {
            QuestionError::InvalidParameter(format!("invalid regex quantifier number '{s}'"))
        })
    }

    fn parse_atom(&mut self) -> Result<RegexAst, QuestionError> {
        let ch = self.peek().ok_or_else(|| {
            QuestionError::InvalidParameter("unexpected end of regex".to_string())
        })?;
        match ch {
            '(' => {
                self.pos += 1;
                let inner = self.parse_alt()?;
                if self.peek() != Some(')') {
                    return Err(QuestionError::InvalidParameter(
                        "unclosed '(' in regex".to_string(),
                    ));
                }
                self.pos += 1;
                Ok(inner)
            }
            '[' => self.parse_class(),
            '.' => {
                self.pos += 1;
                Ok(RegexAst::Atom(CharMatcher::Any))
            }
            '^' => {
                self.pos += 1;
                Ok(RegexAst::AnchorStart)
            }
            '$' => {
                self.pos += 1;
                Ok(RegexAst::AnchorEnd)
            }
            '\\' => {
                self.pos += 1;
                self.parse_escape()
            }
            '*' | '+' | '?' | '{' => Err(QuestionError::InvalidParameter(format!(
                "nothing to repeat before '{ch}' in regex"
            ))),
            literal => {
                self.pos += 1;
                Ok(RegexAst::Atom(CharMatcher::Literal(literal)))
            }
        }
    }

    fn parse_escape(&mut self) -> Result<RegexAst, QuestionError> {
        let ch = self.peek().ok_or_else(|| {
            QuestionError::InvalidParameter("dangling '\\' at end of regex".to_string())
        })?;
        self.pos += 1;
        let matcher = match ch {
            'd' => CharMatcher::Class {
                negated: false,
                ranges: vec![('0', '9')],
                singles: Vec::new(),
            },
            'D' => CharMatcher::Class {
                negated: true,
                ranges: vec![('0', '9')],
                singles: Vec::new(),
            },
            'w' => CharMatcher::Class {
                negated: false,
                ranges: vec![('a', 'z'), ('A', 'Z'), ('0', '9')],
                singles: vec!['_'],
            },
            'W' => CharMatcher::Class {
                negated: true,
                ranges: vec![('a', 'z'), ('A', 'Z'), ('0', '9')],
                singles: vec!['_'],
            },
            's' => CharMatcher::Class {
                negated: false,
                ranges: Vec::new(),
                singles: vec![' ', '\t', '\n', '\r'],
            },
            'S' => CharMatcher::Class {
                negated: true,
                ranges: Vec::new(),
                singles: vec![' ', '\t', '\n', '\r'],
            },
            other => CharMatcher::Literal(other),
        };
        Ok(RegexAst::Atom(matcher))
    }

    fn parse_class(&mut self) -> Result<RegexAst, QuestionError> {
        self.pos += 1; // consume '['
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut singles = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == ']' && (!ranges.is_empty() || !singles.is_empty()) {
                self.pos += 1;
                return Ok(RegexAst::Atom(CharMatcher::Class {
                    negated,
                    ranges,
                    singles,
                }));
            }
            let item = if ch == '\\' {
                self.pos += 1;
                self.peek().ok_or_else(|| {
                    QuestionError::InvalidParameter("unclosed character class in regex".to_string())
                })?
            } else {
                ch
            };
            self.pos += 1;
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&c| c != ']') {
                self.pos += 1; // consume '-'
                let end = self.peek().ok_or_else(|| {
                    QuestionError::InvalidParameter("unclosed character class in regex".to_string())
                })?;
                self.pos += 1;
                ranges.push((item, end));
            } else {
                singles.push(item);
            }
        }
        Err(QuestionError::InvalidParameter(
            "unclosed '[' character class in regex".to_string(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Resolution helpers over NetworkSnapshot
// ---------------------------------------------------------------------------

/// Canonical resolved location in a [`NetworkSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolvedLocation {
    /// Device or host name.
    pub node: String,
    /// Canonical interface name.
    pub interface: String,
    /// `true` for `@enter(node[iface])` (interface link), `false` for `node[iface]` (interface).
    pub is_enter: bool,
}

impl ResolvedLocation {
    /// Formats this location using canonical Batfish notation.
    #[must_use]
    pub fn format(&self) -> String {
        if self.is_enter {
            format!("@enter({}[{}])", self.node, self.interface)
        } else {
            format!("{}[{}]", self.node, self.interface)
        }
    }

    /// Returns the Batfish location type label (`"interface"` or `"interface_link"`).
    #[must_use]
    pub const fn location_type(&self) -> &'static str {
        if self.is_enter {
            "interface_link"
        } else {
            "interface"
        }
    }
}

fn match_name_expr(
    expr: &SpecifierExpr,
    universe: &BTreeSet<String>,
) -> Result<BTreeSet<String>, QuestionError> {
    match expr {
        SpecifierExpr::Exact(lit) => {
            if lit == "*" {
                return Ok(universe.clone());
            }
            let mut set = BTreeSet::new();
            if universe.contains(lit) {
                set.insert(lit.clone());
            }
            Ok(set)
        }
        SpecifierExpr::Regex(pat) => {
            let re = SimpleRegex::compile(pat)?;
            Ok(universe
                .iter()
                .filter(|name| re.is_match(name))
                .cloned()
                .collect())
        }
        SpecifierExpr::Union(a, b) => {
            let mut res = match_name_expr(a, universe)?;
            res.extend(match_name_expr(b, universe)?);
            Ok(res)
        }
        SpecifierExpr::Intersection(a, b) => {
            let lhs = match_name_expr(a, universe)?;
            let rhs = match_name_expr(b, universe)?;
            Ok(lhs.intersection(&rhs).cloned().collect())
        }
        SpecifierExpr::Difference(a, b) => {
            let lhs = match_name_expr(a, universe)?;
            let rhs = match_name_expr(b, universe)?;
            Ok(lhs.difference(&rhs).cloned().collect())
        }
        _ => Err(QuestionError::InvalidParameter(
            "expected name or regex expression".to_string(),
        )),
    }
}

fn all_snapshot_nodes(snapshot: &NetworkSnapshot) -> BTreeSet<String> {
    let mut nodes: BTreeSet<String> = snapshot.devices().keys().cloned().collect();
    nodes.extend(snapshot.hosts().keys().cloned());
    nodes
}

fn all_snapshot_vrfs(snapshot: &NetworkSnapshot) -> BTreeSet<String> {
    let mut vrfs = BTreeSet::new();
    vrfs.insert(DEFAULT_VRF.to_string());
    for dev in snapshot.devices().values() {
        vrfs.extend(dev.neutral.vrfs.keys().cloned());
        for iface in dev.neutral.interfaces.values() {
            if let Some(vrf) = iface.vrf() {
                vrfs.insert(vrf.to_string());
            }
        }
    }
    for host in snapshot.hosts().values() {
        vrfs.insert(host.effective_vrf().to_string());
    }
    vrfs
}

fn all_snapshot_roles(snapshot: &NetworkSnapshot) -> BTreeSet<String> {
    let mut roles = BTreeSet::new();
    for dev in snapshot.devices().values() {
        if let Some(role) = dev.neutral.system.device_role {
            roles.insert(role.as_str().to_string());
        }
    }
    roles
}

fn device_has_vrf(snapshot: &NetworkSnapshot, node: &str, matched_vrfs: &BTreeSet<String>) -> bool {
    if let Some(dev) = snapshot.device(node) {
        if dev.neutral.vrfs.keys().any(|v| matched_vrfs.contains(v)) {
            return true;
        }
        return dev.neutral.interfaces.values().any(|iface| {
            let eff = iface.vrf().unwrap_or(DEFAULT_VRF);
            matched_vrfs.contains(eff)
        });
    }
    snapshot
        .host(node)
        .is_some_and(|h| matched_vrfs.contains(h.effective_vrf()))
}

/// Evaluates a node specifier AST against `snapshot`, returning sorted matching node names.
///
/// # Errors
///
/// Returns [`QuestionError::InvalidParameter`] for unsupported constructs in a node context.
pub fn resolve_nodes(
    expr: &SpecifierExpr,
    snapshot: &NetworkSnapshot,
) -> Result<BTreeSet<String>, QuestionError> {
    let all_nodes = all_snapshot_nodes(snapshot);
    match expr {
        SpecifierExpr::Exact(_) | SpecifierExpr::Regex(_) => match_name_expr(expr, &all_nodes),
        SpecifierExpr::Role(role_expr) => {
            let roles = all_snapshot_roles(snapshot);
            let matched_roles = match_name_expr(role_expr, &roles)?;
            Ok(snapshot
                .devices()
                .iter()
                .filter(|(_, dev)| {
                    dev.neutral
                        .system
                        .device_role
                        .is_some_and(|r| matched_roles.contains(r.as_str()))
                })
                .map(|(name, _)| name.clone())
                .collect())
        }
        SpecifierExpr::Vrf(vrf_expr) => {
            let vrfs = all_snapshot_vrfs(snapshot);
            let matched_vrfs = match_name_expr(vrf_expr, &vrfs)?;
            Ok(all_nodes
                .into_iter()
                .filter(|node| device_has_vrf(snapshot, node, &matched_vrfs))
                .collect())
        }
        SpecifierExpr::Bracket { node, .. } => resolve_nodes(node, snapshot),
        SpecifierExpr::Enter(inner) => resolve_nodes(inner, snapshot),
        SpecifierExpr::Union(a, b) => {
            let mut res = resolve_nodes(a, snapshot)?;
            res.extend(resolve_nodes(b, snapshot)?);
            Ok(res)
        }
        SpecifierExpr::Intersection(a, b) => {
            let lhs = resolve_nodes(a, snapshot)?;
            let rhs = resolve_nodes(b, snapshot)?;
            Ok(lhs.intersection(&rhs).cloned().collect())
        }
        SpecifierExpr::Difference(a, b) => {
            let lhs = resolve_nodes(a, snapshot)?;
            let rhs = resolve_nodes(b, snapshot)?;
            Ok(lhs.difference(&rhs).cloned().collect())
        }
        SpecifierExpr::In(_) | SpecifierExpr::Out(_) => Err(QuestionError::InvalidParameter(
            "@in/@out is not valid in a node specifier".to_string(),
        )),
    }
}

fn all_snapshot_interfaces(snapshot: &NetworkSnapshot) -> BTreeSet<(String, String)> {
    let mut set = BTreeSet::new();
    for (node, dev) in snapshot.devices() {
        for iface in dev.neutral.interfaces.keys() {
            set.insert((node.clone(), iface.clone()));
        }
    }
    for (host_name, host) in snapshot.hosts() {
        set.insert((host_name.clone(), host.interface.clone()));
    }
    set
}

fn interface_vrf<'a>(
    snapshot: &'a NetworkSnapshot,
    node: &str,
    iface_name: &str,
) -> Option<&'a str> {
    if let Some(dev) = snapshot.device(node) {
        return dev
            .neutral
            .interfaces
            .get(iface_name)
            .map(|i| i.vrf().unwrap_or(DEFAULT_VRF));
    }
    snapshot
        .host(node)
        .filter(|h| h.interface == iface_name)
        .map(HostEndpoint::effective_vrf)
}

/// Evaluates an interface specifier AST against `snapshot`, returning sorted `(node, interface)` pairs.
///
/// # Errors
///
/// Returns [`QuestionError::InvalidParameter`] for invalid sub-expressions.
pub fn resolve_interfaces(
    expr: &SpecifierExpr,
    snapshot: &NetworkSnapshot,
) -> Result<BTreeSet<(String, String)>, QuestionError> {
    let all_ifaces = all_snapshot_interfaces(snapshot);
    match expr {
        SpecifierExpr::Exact(lit) => {
            if lit == "*" {
                return Ok(all_ifaces);
            }
            // Match either as a node name (all interfaces on that node) or as an interface name.
            let mut set = BTreeSet::new();
            for (node, iface) in &all_ifaces {
                if node == lit || iface == lit {
                    set.insert((node.clone(), iface.clone()));
                }
            }
            Ok(set)
        }
        SpecifierExpr::Regex(pat) => {
            let re = SimpleRegex::compile(pat)?;
            Ok(all_ifaces
                .into_iter()
                .filter(|(node, iface)| re.is_match(iface) || re.is_match(node))
                .collect())
        }
        SpecifierExpr::Bracket { node, member } => {
            let matched_nodes = resolve_nodes(node, snapshot)?;
            let mut result = BTreeSet::new();
            for n in matched_nodes {
                let node_ifaces: BTreeSet<String> = all_ifaces
                    .iter()
                    .filter(|(nd, _)| nd == &n)
                    .map(|(_, i)| i.clone())
                    .collect();
                let matched_ifaces = match_name_expr(member, &node_ifaces)?;
                for i in matched_ifaces {
                    result.insert((n.clone(), i));
                }
            }
            Ok(result)
        }
        SpecifierExpr::Vrf(vrf_expr) => {
            let vrfs = all_snapshot_vrfs(snapshot);
            let matched_vrfs = match_name_expr(vrf_expr, &vrfs)?;
            Ok(all_ifaces
                .into_iter()
                .filter(|(node, iface)| {
                    interface_vrf(snapshot, node, iface).is_some_and(|v| matched_vrfs.contains(v))
                })
                .collect())
        }
        SpecifierExpr::Role(role_expr) => {
            let matched_nodes = resolve_nodes(&SpecifierExpr::Role(role_expr.clone()), snapshot)?;
            Ok(all_ifaces
                .into_iter()
                .filter(|(node, _)| matched_nodes.contains(node))
                .collect())
        }
        SpecifierExpr::Enter(inner) => resolve_interfaces(inner, snapshot),
        SpecifierExpr::Union(a, b) => {
            let mut res = resolve_interfaces(a, snapshot)?;
            res.extend(resolve_interfaces(b, snapshot)?);
            Ok(res)
        }
        SpecifierExpr::Intersection(a, b) => {
            let lhs = resolve_interfaces(a, snapshot)?;
            let rhs = resolve_interfaces(b, snapshot)?;
            Ok(lhs.intersection(&rhs).cloned().collect())
        }
        SpecifierExpr::Difference(a, b) => {
            let lhs = resolve_interfaces(a, snapshot)?;
            let rhs = resolve_interfaces(b, snapshot)?;
            Ok(lhs.difference(&rhs).cloned().collect())
        }
        SpecifierExpr::In(_) | SpecifierExpr::Out(_) => Err(QuestionError::InvalidParameter(
            "@in/@out is not valid in an interface specifier".to_string(),
        )),
    }
}

/// Evaluates a location specifier AST against `snapshot`.
///
/// # Errors
///
/// Returns [`QuestionError::InvalidParameter`] for invalid sub-expressions.
pub fn resolve_locations(
    expr: &SpecifierExpr,
    snapshot: &NetworkSnapshot,
) -> Result<BTreeSet<ResolvedLocation>, QuestionError> {
    match expr {
        SpecifierExpr::Enter(inner) => {
            let ifaces = resolve_interfaces(inner, snapshot)?;
            Ok(ifaces
                .into_iter()
                .map(|(node, interface)| ResolvedLocation {
                    node,
                    interface,
                    is_enter: true,
                })
                .collect())
        }
        SpecifierExpr::Union(a, b) => {
            let mut res = resolve_locations(a, snapshot)?;
            res.extend(resolve_locations(b, snapshot)?);
            Ok(res)
        }
        SpecifierExpr::Intersection(a, b) => {
            let lhs = resolve_locations(a, snapshot)?;
            let rhs = resolve_locations(b, snapshot)?;
            Ok(lhs.intersection(&rhs).cloned().collect())
        }
        SpecifierExpr::Difference(a, b) => {
            let lhs = resolve_locations(a, snapshot)?;
            let rhs = resolve_locations(b, snapshot)?;
            Ok(lhs.difference(&rhs).cloned().collect())
        }
        other => {
            let ifaces = resolve_interfaces(other, snapshot)?;
            Ok(ifaces
                .into_iter()
                .map(|(node, interface)| ResolvedLocation {
                    node,
                    interface,
                    is_enter: false,
                })
                .collect())
        }
    }
}

// ---------------------------------------------------------------------------
// IP interval set algebra for ResolveIpSpecifierQuestion
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct IpSpaceSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpSpaceSet {
    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(addr) => {
                let bits = addr.to_bits();
                Self {
                    v4: vec![(bits, bits)],
                    v6: Vec::new(),
                }
            }
            IpAddr::V6(addr) => {
                let bits = addr.to_bits();
                Self {
                    v4: Vec::new(),
                    v6: vec![(bits, bits)],
                }
            }
        }
    }

    fn from_v4_prefix(prefix: Ipv4Prefix) -> Self {
        let net = prefix.network().to_bits();
        let len = prefix.prefix_len();
        let mask = if len == 0 {
            0
        } else {
            u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
        };
        let end = net | !mask;
        Self {
            v4: vec![(net, end)],
            v6: Vec::new(),
        }
    }

    fn from_v6_prefix(prefix: Ipv6Prefix) -> Self {
        let net = prefix.network().to_bits();
        let len = prefix.prefix_len();
        let mask = if len == 0 {
            0
        } else {
            u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
        };
        let end = net | !mask;
        Self {
            v4: Vec::new(),
            v6: vec![(net, end)],
        }
    }

    fn union(&self, other: &Self) -> Self {
        Self {
            v4: merge_u32_intervals(&self.v4, &other.v4),
            v6: merge_u128_intervals(&self.v6, &other.v6),
        }
    }

    fn intersection(&self, other: &Self) -> Self {
        Self {
            v4: intersect_u32_intervals(&self.v4, &other.v4),
            v6: intersect_u128_intervals(&self.v6, &other.v6),
        }
    }

    fn difference(&self, other: &Self) -> Self {
        Self {
            v4: diff_u32_intervals(&self.v4, &other.v4),
            v6: diff_u128_intervals(&self.v6, &other.v6),
        }
    }

    fn to_canonical_strings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for &(lo, hi) in &self.v4 {
            out.push(format_v4_interval(lo, hi));
        }
        for &(lo, hi) in &self.v6 {
            out.push(format_v6_interval(lo, hi));
        }
        out
    }
}

fn format_v4_interval(lo: u32, hi: u32) -> String {
    if lo == hi {
        return Ipv4Addr::from_bits(lo).to_string();
    }
    let size = u64::from(hi) - u64::from(lo) + 1;
    if size.is_power_of_two() && (u64::from(lo) & (size - 1)) == 0 {
        let host_bits = size.trailing_zeros();
        let prefix_len = 32 - host_bits;
        return format!("{}/{prefix_len}", Ipv4Addr::from_bits(lo));
    }
    format!("{}-{}", Ipv4Addr::from_bits(lo), Ipv4Addr::from_bits(hi))
}

fn format_v6_interval(lo: u128, hi: u128) -> String {
    if lo == hi {
        return Ipv6Addr::from_bits(lo).to_string();
    }
    let span = hi - lo;
    if span == u128::MAX {
        return "::/0".to_string();
    }
    let size = span + 1;
    if size.is_power_of_two() && (lo & (size - 1)) == 0 {
        let host_bits = size.trailing_zeros();
        let prefix_len = 128 - host_bits;
        return format!("{}/{prefix_len}", Ipv6Addr::from_bits(lo));
    }
    format!("{}-{}", Ipv6Addr::from_bits(lo), Ipv6Addr::from_bits(hi))
}

fn merge_u32_intervals(a: &[(u32, u32)], b: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut all = Vec::with_capacity(a.len() + b.len());
    all.extend_from_slice(a);
    all.extend_from_slice(b);
    all.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (lo, hi) in all {
        if let Some(last) = merged.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            if hi > last.1 {
                last.1 = hi;
            }
            continue;
        }
        merged.push((lo, hi));
    }
    merged
}

fn intersect_u32_intervals(a: &[(u32, u32)], b: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let lo = a[i].0.max(b[j].0);
        let hi = a[i].1.min(b[j].1);
        if lo <= hi {
            out.push((lo, hi));
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

fn diff_u32_intervals(a: &[(u32, u32)], b: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for &(mut lo, hi) in a {
        let mut empty = false;
        for &(blo, bhi) in b {
            if bhi < lo {
                continue;
            }
            if blo > hi {
                break;
            }
            if blo > lo {
                out.push((lo, blo - 1));
            }
            if bhi >= hi {
                empty = true;
                break;
            }
            lo = bhi + 1;
        }
        if !empty && lo <= hi {
            out.push((lo, hi));
        }
    }
    out
}

fn merge_u128_intervals(a: &[(u128, u128)], b: &[(u128, u128)]) -> Vec<(u128, u128)> {
    let mut all = Vec::with_capacity(a.len() + b.len());
    all.extend_from_slice(a);
    all.extend_from_slice(b);
    all.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (lo, hi) in all {
        if let Some(last) = merged.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            if hi > last.1 {
                last.1 = hi;
            }
            continue;
        }
        merged.push((lo, hi));
    }
    merged
}

fn intersect_u128_intervals(a: &[(u128, u128)], b: &[(u128, u128)]) -> Vec<(u128, u128)> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let lo = a[i].0.max(b[j].0);
        let hi = a[i].1.min(b[j].1);
        if lo <= hi {
            out.push((lo, hi));
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

fn diff_u128_intervals(a: &[(u128, u128)], b: &[(u128, u128)]) -> Vec<(u128, u128)> {
    let mut out = Vec::new();
    for &(mut lo, hi) in a {
        let mut empty = false;
        for &(blo, bhi) in b {
            if bhi < lo {
                continue;
            }
            if blo > hi {
                break;
            }
            if blo > lo {
                out.push((lo, blo - 1));
            }
            if bhi >= hi {
                empty = true;
                break;
            }
            lo = bhi + 1;
        }
        if !empty && lo <= hi {
            out.push((lo, hi));
        }
    }
    out
}

fn ips_of_interface(snapshot: &NetworkSnapshot, node: &str, iface: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if let Some(dev) = snapshot.device(node) {
        if let Some(ni) = dev.neutral.interfaces.get(iface) {
            ips.extend(ni.ipv4_addresses().iter().map(|p| IpAddr::V4(p.addr())));
            ips.extend(ni.ipv6_addresses().iter().map(|p| IpAddr::V6(p.addr())));
        }
    } else if let Some(host) = snapshot.host(node)
        && host.interface == iface
    {
        ips.extend(host.ipv4_addresses.iter().map(|p| IpAddr::V4(p.addr())));
        ips.extend(host.ipv6_addresses.iter().map(|p| IpAddr::V6(p.addr())));
    }
    ips
}

fn parse_ip_literal(lit: &str) -> Option<IpSpaceSet> {
    if let Ok(ip) = lit.parse::<IpAddr>() {
        return Some(IpSpaceSet::from_ip(ip));
    }
    if let Ok(v4p) = lit.parse::<Ipv4Prefix>() {
        return Some(IpSpaceSet::from_v4_prefix(v4p));
    }
    if let Ok(v6p) = lit.parse::<Ipv6Prefix>() {
        return Some(IpSpaceSet::from_v6_prefix(v6p));
    }
    if let Some((start_s, end_s)) = lit.split_once('-') {
        if let (Ok(s), Ok(e)) = (start_s.parse::<Ipv4Addr>(), end_s.parse::<Ipv4Addr>())
            && s <= e
        {
            return Some(IpSpaceSet {
                v4: vec![(s.to_bits(), e.to_bits())],
                v6: Vec::new(),
            });
        }
        if let (Ok(s), Ok(e)) = (start_s.parse::<Ipv6Addr>(), end_s.parse::<Ipv6Addr>())
            && s <= e
        {
            return Some(IpSpaceSet {
                v4: Vec::new(),
                v6: vec![(s.to_bits(), e.to_bits())],
            });
        }
    }
    None
}

fn resolve_ip_space(
    expr: &SpecifierExpr,
    snapshot: &NetworkSnapshot,
) -> Result<IpSpaceSet, QuestionError> {
    match expr {
        SpecifierExpr::Exact(lit) => {
            if let Some(ip_set) = parse_ip_literal(lit) {
                return Ok(ip_set);
            }
            let ifaces = resolve_interfaces(expr, snapshot)?;
            let mut acc = IpSpaceSet::default();
            for (node, iface) in ifaces {
                for ip in ips_of_interface(snapshot, &node, &iface) {
                    acc = acc.union(&IpSpaceSet::from_ip(ip));
                }
            }
            Ok(acc)
        }
        SpecifierExpr::Union(a, b) => {
            let lhs = resolve_ip_space(a, snapshot)?;
            let rhs = resolve_ip_space(b, snapshot)?;
            Ok(lhs.union(&rhs))
        }
        SpecifierExpr::Intersection(a, b) => {
            let lhs = resolve_ip_space(a, snapshot)?;
            let rhs = resolve_ip_space(b, snapshot)?;
            Ok(lhs.intersection(&rhs))
        }
        SpecifierExpr::Difference(a, b) => {
            let lhs = resolve_ip_space(a, snapshot)?;
            let rhs = resolve_ip_space(b, snapshot)?;
            Ok(lhs.difference(&rhs))
        }
        other => {
            let ifaces = resolve_interfaces(other, snapshot)?;
            let mut acc = IpSpaceSet::default();
            for (node, iface) in ifaces {
                for ip in ips_of_interface(snapshot, &node, &iface) {
                    acc = acc.union(&IpSpaceSet::from_ip(ip));
                }
            }
            Ok(acc)
        }
    }
}

/// Filter entry resolved from a [`NetworkSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ResolvedFilter {
    node: String,
    filter_name: String,
    ip_version: &'static str,
}

fn all_snapshot_filters(snapshot: &NetworkSnapshot) -> BTreeSet<ResolvedFilter> {
    let mut set = BTreeSet::new();
    for (node, dev) in snapshot.devices() {
        for acl in dev.neutral.ipv4_acls_or_empty().keys() {
            set.insert(ResolvedFilter {
                node: node.clone(),
                filter_name: acl.clone(),
                ip_version: "ipv4",
            });
        }
        for acl in dev.neutral.ipv6_acls_or_empty().keys() {
            set.insert(ResolvedFilter {
                node: node.clone(),
                filter_name: acl.clone(),
                ip_version: "ipv6",
            });
        }
    }
    set
}

fn interface_applied_filters(
    node: &str,
    iface: &NeutralInterface,
    ingress: bool,
) -> Vec<ResolvedFilter> {
    let mut out = Vec::new();
    let v4 = if ingress {
        iface.ingress_ipv4_acl()
    } else {
        iface.egress_ipv4_acl()
    };
    let v6 = if ingress {
        iface.ingress_ipv6_acl()
    } else {
        iface.egress_ipv6_acl()
    };
    if let Some(name) = v4 {
        out.push(ResolvedFilter {
            node: node.to_string(),
            filter_name: name.to_string(),
            ip_version: "ipv4",
        });
    }
    if let Some(name) = v6 {
        out.push(ResolvedFilter {
            node: node.to_string(),
            filter_name: name.to_string(),
            ip_version: "ipv6",
        });
    }
    out
}

fn resolve_filters(
    expr: &SpecifierExpr,
    snapshot: &NetworkSnapshot,
) -> Result<BTreeSet<ResolvedFilter>, QuestionError> {
    let all = all_snapshot_filters(snapshot);
    match expr {
        SpecifierExpr::Exact(lit) => {
            if lit == "*" {
                return Ok(all);
            }
            Ok(all
                .into_iter()
                .filter(|f| f.filter_name == *lit || f.node == *lit)
                .collect())
        }
        SpecifierExpr::Regex(pat) => {
            let re = SimpleRegex::compile(pat)?;
            Ok(all
                .into_iter()
                .filter(|f| re.is_match(&f.filter_name))
                .collect())
        }
        SpecifierExpr::Bracket { node, member } => {
            let matched_nodes = resolve_nodes(node, snapshot)?;
            let mut result = BTreeSet::new();
            for n in matched_nodes {
                let node_filters: BTreeSet<String> = all
                    .iter()
                    .filter(|f| f.node == n)
                    .map(|f| f.filter_name.clone())
                    .collect();
                let matched_names = match_name_expr(member, &node_filters)?;
                for f in all
                    .iter()
                    .filter(|f| f.node == n && matched_names.contains(&f.filter_name))
                {
                    result.insert(f.clone());
                }
            }
            Ok(result)
        }
        SpecifierExpr::In(inner) | SpecifierExpr::Out(inner) => {
            let ingress = matches!(expr, SpecifierExpr::In(_));
            let ifaces = resolve_interfaces(inner, snapshot)?;
            let mut result = BTreeSet::new();
            for (node, iface_name) in ifaces {
                if let Some(dev) = snapshot.device(&node)
                    && let Some(iface) = dev.neutral.interfaces.get(&iface_name)
                {
                    for f in interface_applied_filters(&node, iface, ingress) {
                        result.insert(f);
                    }
                }
            }
            Ok(result)
        }
        SpecifierExpr::Role(role_expr) => {
            let matched_nodes = resolve_nodes(&SpecifierExpr::Role(role_expr.clone()), snapshot)?;
            Ok(all
                .into_iter()
                .filter(|f| matched_nodes.contains(&f.node))
                .collect())
        }
        SpecifierExpr::Vrf(vrf_expr) => {
            let matched_nodes = resolve_nodes(&SpecifierExpr::Vrf(vrf_expr.clone()), snapshot)?;
            Ok(all
                .into_iter()
                .filter(|f| matched_nodes.contains(&f.node))
                .collect())
        }
        SpecifierExpr::Enter(_) => Err(QuestionError::InvalidParameter(
            "@enter(...) is not valid in a filter specifier".to_string(),
        )),
        SpecifierExpr::Union(a, b) => {
            let mut res = resolve_filters(a, snapshot)?;
            res.extend(resolve_filters(b, snapshot)?);
            Ok(res)
        }
        SpecifierExpr::Intersection(a, b) => {
            let lhs = resolve_filters(a, snapshot)?;
            let rhs = resolve_filters(b, snapshot)?;
            Ok(lhs.intersection(&rhs).cloned().collect())
        }
        SpecifierExpr::Difference(a, b) => {
            let lhs = resolve_filters(a, snapshot)?;
            let rhs = resolve_filters(b, snapshot)?;
            Ok(lhs.difference(&rhs).cloned().collect())
        }
    }
}

// ---------------------------------------------------------------------------
// 6 Batfish Specifier Resolution Questions
// ---------------------------------------------------------------------------

/// Batfish-analogous `resolveNodeSpecifier` question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveNodeSpecifierQuestion {
    /// Node specifier expression (e.g. `"/.*edge.*/, r1 \\ @role(firewall)"`).
    pub nodes: String,
}

impl ResolveNodeSpecifierQuestion {
    /// Creates a new [`ResolveNodeSpecifierQuestion`] for the given specifier expression.
    #[must_use]
    pub fn new(nodes: impl Into<String>) -> Self {
        Self {
            nodes: nodes.into(),
        }
    }

    /// Evaluates the node specifier against `snapshot` and returns a sorted [`AnswerTable`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `self.nodes` is not a valid specifier.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let expr = parse_specifier(&self.nodes)?;
        let resolved = resolve_nodes(&expr, snapshot)?;
        let columns = vec![AnswerColumn::new("node", AnswerColumnType::String)];
        let rows: Vec<AnswerRow> = resolved
            .into_iter()
            .map(|node| AnswerRow::new().with_value("node", node))
            .collect();
        Ok(AnswerTable::new("resolve_node_specifier", columns).with_rows(rows))
    }
}

/// Batfish-analogous `resolveInterfaceSpecifier` question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveInterfaceSpecifierQuestion {
    /// Interface specifier expression (e.g. `"r1[/Gi.*/], @vrf(BLUE)"`).
    pub interfaces: String,
    /// Optional node specifier filter further scoping matched interfaces.
    pub nodes: Option<String>,
}

impl ResolveInterfaceSpecifierQuestion {
    /// Creates a new [`ResolveInterfaceSpecifierQuestion`].
    #[must_use]
    pub fn new(interfaces: impl Into<String>) -> Self {
        Self {
            interfaces: interfaces.into(),
            nodes: None,
        }
    }

    /// Restricts resolved interfaces to nodes matching `nodes` specifier.
    #[must_use]
    pub fn with_nodes(mut self, nodes: impl Into<String>) -> Self {
        self.nodes = Some(nodes.into());
        self
    }

    /// Evaluates the interface specifier against `snapshot` and returns a sorted [`AnswerTable`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any specifier expression is invalid.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let expr = parse_specifier(&self.interfaces)?;
        let mut resolved = resolve_interfaces(&expr, snapshot)?;
        if let Some(node_spec) = &self.nodes {
            let node_expr = parse_specifier(node_spec)?;
            let allowed_nodes = resolve_nodes(&node_expr, snapshot)?;
            resolved.retain(|(node, _)| allowed_nodes.contains(node));
        }

        let columns = vec![
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("interface_name", AnswerColumnType::String),
        ];
        let rows: Vec<AnswerRow> = resolved
            .into_iter()
            .map(|(node, iface)| {
                AnswerRow::new()
                    .with_value("interface", format!("{node}[{iface}]"))
                    .with_value("node", node)
                    .with_value("interface_name", iface)
            })
            .collect();
        Ok(AnswerTable::new("resolve_interface_specifier", columns).with_rows(rows))
    }
}

/// Batfish-analogous `resolveIpSpecifier` question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveIpSpecifierQuestion {
    /// IP space specifier expression (IPs, CIDRs, ranges, nodes, interfaces, and set ops).
    pub ips: String,
}

impl ResolveIpSpecifierQuestion {
    /// Creates a new [`ResolveIpSpecifierQuestion`].
    #[must_use]
    pub fn new(ips: impl Into<String>) -> Self {
        Self { ips: ips.into() }
    }

    /// Evaluates the IP specifier against `snapshot` and returns a sorted [`AnswerTable`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `self.ips` is not a valid specifier.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let expr = parse_specifier(&self.ips)?;
        let ip_space = resolve_ip_space(&expr, snapshot)?;
        let columns = vec![AnswerColumn::new("ip_space", AnswerColumnType::String)];
        let rows: Vec<AnswerRow> = ip_space
            .to_canonical_strings()
            .into_iter()
            .map(|entry| AnswerRow::new().with_value("ip_space", entry))
            .collect();
        Ok(AnswerTable::new("resolve_ip_specifier", columns).with_rows(rows))
    }
}

/// Batfish-analogous `resolveLocationSpecifier` question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveLocationSpecifierQuestion {
    /// Location specifier expression (e.g. `"@enter(r1[Gi0/0]), r2"`).
    pub locations: String,
}

impl ResolveLocationSpecifierQuestion {
    /// Creates a new [`ResolveLocationSpecifierQuestion`].
    #[must_use]
    pub fn new(locations: impl Into<String>) -> Self {
        Self {
            locations: locations.into(),
        }
    }

    /// Evaluates the location specifier against `snapshot` and returns a sorted [`AnswerTable`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `self.locations` is not a valid specifier.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let expr = parse_specifier(&self.locations)?;
        let resolved = resolve_locations(&expr, snapshot)?;
        let columns = vec![
            AnswerColumn::new("location", AnswerColumnType::String),
            AnswerColumn::new("location_type", AnswerColumnType::String),
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
        ];
        let rows: Vec<AnswerRow> = resolved
            .into_iter()
            .map(|loc| {
                AnswerRow::new()
                    .with_value("location", loc.format())
                    .with_value("location_type", loc.location_type())
                    .with_value("node", loc.node)
                    .with_value("interface", loc.interface)
            })
            .collect();
        Ok(AnswerTable::new("resolve_location_specifier", columns).with_rows(rows))
    }
}

/// Batfish-analogous `resolveIpsOfLocationSpecifier` question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveIpsOfLocationSpecifierQuestion {
    /// Location specifier expression whose owned IP addresses are resolved.
    pub locations: String,
}

impl ResolveIpsOfLocationSpecifierQuestion {
    /// Creates a new [`ResolveIpsOfLocationSpecifierQuestion`].
    #[must_use]
    pub fn new(locations: impl Into<String>) -> Self {
        Self {
            locations: locations.into(),
        }
    }

    /// Resolves locations and their owned IP addresses from `snapshot`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `self.locations` is not a valid specifier.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let expr = parse_specifier(&self.locations)?;
        let resolved = resolve_locations(&expr, snapshot)?;
        let columns = vec![
            AnswerColumn::new("location", AnswerColumnType::String),
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("ips", AnswerColumnType::List),
        ];
        let mut grouped: BTreeMap<ResolvedLocation, Vec<String>> = BTreeMap::new();
        for loc in resolved {
            let mut ips: Vec<String> = ips_of_interface(snapshot, &loc.node, &loc.interface)
                .into_iter()
                .map(|ip| ip.to_string())
                .collect();
            ips.sort();
            ips.dedup();
            grouped.insert(loc, ips);
        }

        let rows: Vec<AnswerRow> = grouped
            .into_iter()
            .map(|(loc, ips)| {
                let ip_list = AnswerValue::List(ips.into_iter().map(AnswerValue::String).collect());
                AnswerRow::new()
                    .with_value("location", loc.format())
                    .with_value("node", loc.node)
                    .with_value("interface", loc.interface)
                    .with_value("ips", ip_list)
            })
            .collect();
        Ok(AnswerTable::new("resolve_ips_of_location_specifier", columns).with_rows(rows))
    }
}

/// Batfish-analogous `resolveFilterSpecifier` question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveFilterSpecifierQuestion {
    /// Filter specifier expression (e.g. `"/.*INGRESS.*/, @in(r1[Gi0/0])"`).
    pub filters: String,
    /// Optional node specifier filter scoping returned filters.
    pub nodes: Option<String>,
}

impl ResolveFilterSpecifierQuestion {
    /// Creates a new [`ResolveFilterSpecifierQuestion`].
    #[must_use]
    pub fn new(filters: impl Into<String>) -> Self {
        Self {
            filters: filters.into(),
            nodes: None,
        }
    }

    /// Restricts resolved filters to nodes matching `nodes` specifier.
    #[must_use]
    pub fn with_nodes(mut self, nodes: impl Into<String>) -> Self {
        self.nodes = Some(nodes.into());
        self
    }

    /// Evaluates the filter specifier against `snapshot` and returns a sorted [`AnswerTable`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any specifier expression is invalid.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let expr = parse_specifier(&self.filters)?;
        let mut resolved = resolve_filters(&expr, snapshot)?;
        if let Some(node_spec) = &self.nodes {
            let node_expr = parse_specifier(node_spec)?;
            let allowed_nodes = resolve_nodes(&node_expr, snapshot)?;
            resolved.retain(|f| allowed_nodes.contains(&f.node));
        }

        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("filter_name", AnswerColumnType::String),
            AnswerColumn::new("ip_version", AnswerColumnType::String),
        ];
        let rows: Vec<AnswerRow> = resolved
            .into_iter()
            .map(|f| {
                AnswerRow::new()
                    .with_value("node", f.node)
                    .with_value("filter_name", f.filter_name)
                    .with_value("ip_version", f.ip_version)
            })
            .collect();
        Ok(AnswerTable::new("resolve_filter_specifier", columns).with_rows(rows))
    }
}
