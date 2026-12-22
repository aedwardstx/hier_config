#[allow(clippy::wildcard_imports)]
use super::*;

pub(super) fn parse_vlan_id(s: &str) -> Option<u16> {
    s.parse::<u16>().ok().filter(|&v| (1..=4094).contains(&v))
}

pub(super) fn vext(
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> &mut hier_config_ir::PlatformExtensionData {
    vendor_ext_data(vendor_ext, Platform::JuniperJunos)
}

pub(super) fn join_u32s(vals: &[u32]) -> String {
    vals.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn emit_junos_dscps(
    j: &mut JE<'_>,
    base: &str,
    dscps: &[u8],
) -> Result<(), RenderError> {
    match dscps {
        [] => Ok(()),
        [d] => jf!(j, "{base} from dscp {}", format_junos_dscp_value(*d)),
        many => {
            let joined = many
                .iter()
                .map(|&d| format_junos_dscp_value(d))
                .collect::<Vec<_>>()
                .join(" ");
            jf!(j, "{base} from dscp [ {joined} ]")
        }
    }
}

pub(super) fn vlan_name_map(model: &NeutralConfig) -> BTreeMap<String, u16> {
    model.vlans().map_or_default(|vlans| {
        vlans
            .values()
            .filter_map(|v| v.name.as_ref().map(|n| (n.clone(), v.id)))
            .collect()
    })
}

pub(super) fn mark_def(
    consumed: &mut ConsumedNodes,
    kind: StructureKind,
    name: &str,
    ids: &[NodeId],
) {
    let sid = StructureId::new(kind, name);
    for &id in ids {
        consumed.mark(id);
        consumed.record_definition(sid.clone(), id);
    }
}

pub(super) fn parse_policy_action(s: &str) -> Option<RoutePolicyAction> {
    match s {
        "accept" => Some(RoutePolicyAction::Permit),
        "reject" => Some(RoutePolicyAction::Deny),
        _ => None,
    }
}

pub(super) fn normalize_junos_tokens(tokens: &mut [Cow<'_, str>]) -> bool {
    if tokens.first().map(Cow::as_ref) != Some("set") {
        return false;
    }
    let mut changed = false;
    if tokens.len() >= 8
        && tokens[1] == "interfaces"
        && tokens[3] == "unit"
        && tokens[5] == "family"
        && tokens[6] == "ethernet-switching"
        && tokens[7] == "port-mode"
    {
        tokens[7] = Cow::Borrowed("interface-mode");
        changed = true;
    }
    if tokens.len() >= 9
        && tokens[1] == "firewall"
        && tokens[2] == "family"
        && tokens[4] == "filter"
        && tokens[6] == "term"
    {
        if tokens[8] == "then" && tokens.get(9).map(Cow::as_ref) == Some("reject") {
            tokens[9] = Cow::Borrowed("discard");
            changed = true;
        } else if tokens[8] == "from"
            && matches!(
                tokens.get(9).map(Cow::as_ref),
                Some("source-port" | "destination-port")
            )
            && let Some(port_tok) = tokens.get(10)
        {
            let canon = canonicalize_port_range_token_cow(port_tok.as_ref()).into_owned();
            if canon != port_tok.as_ref() {
                tokens[10] = Cow::Owned(canon);
                changed = true;
            }
        }
    }
    if tokens.last().map(Cow::as_ref) == Some("reject")
        && tokens.iter().any(|t| t == "static")
        && tokens.iter().any(|t| t == "route")
        && let Some(last) = tokens.last_mut()
    {
        *last = Cow::Borrowed("discard");
        changed = true;
    }
    changed
}

pub(super) fn canonicalize_junos_set_line_cow(line: &str) -> Cow<'_, str> {
    if let Some(rest) = line.strip_prefix("set deactivate ") {
        return Cow::Owned(format!("deactivate {rest}"));
    }
    if let Some(rest) = line.strip_prefix("set activate ") {
        return Cow::Owned(format!("activate {rest}"));
    }
    if !line.contains('"') {
        let mut refs: Vec<Cow<'_, str>> =
            line.split_ascii_whitespace().map(Cow::Borrowed).collect();
        let changed = normalize_junos_tokens(&mut refs);
        if !changed && !line.contains("  ") && !line.contains('\t') {
            return Cow::Borrowed(line);
        }
        let mut out = String::with_capacity(line.len() + 8);
        for (idx, tok) in refs.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            out.push_str(tok);
        }
        return Cow::Owned(out);
    }
    let mut out: Vec<Cow<'_, str>> = tokenize_junos_line(line)
        .into_iter()
        .map(Cow::Owned)
        .collect();
    if out.first().map(Cow::as_ref) != Some("set") {
        return Cow::Borrowed(line);
    }
    normalize_junos_tokens(&mut out);
    Cow::Owned(
        out.iter()
            .map(|t| format_junos_token(t))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

pub(super) fn canonicalize_port_range_token_cow(tok: &str) -> Cow<'_, str> {
    if let Some((start, end)) = tok.split_once('-') {
        let cs = canonicalize_port_token_cow(start);
        let ce = canonicalize_port_token_cow(end);
        if cs.as_ref() == start && ce.as_ref() == end {
            Cow::Borrowed(tok)
        } else {
            Cow::Owned(format!("{cs}-{ce}"))
        }
    } else {
        canonicalize_port_token_cow(tok)
    }
}

pub(super) fn tokenize_junos_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote_char: Option<char> = None;
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote_char.is_some() {
            escaped = true;
            continue;
        }
        if let Some(q) = quote_char {
            let closes = (q == '"' && ch == '"') || (q == '\u{201C}' && ch == '\u{201D}');
            if closes {
                quote_char = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        if (ch == '"' || ch == '\u{201C}') && current.is_empty() {
            quote_char = Some(ch);
        } else if ch == '"' {
            quote_char = Some('"');
        } else if ch.is_ascii_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub(super) fn clean_junos_description(parts: &[&str]) -> String {
    let joined = parts.join(" ");
    let trimmed = joined.trim();
    for (open, close) in [('\u{201C}', '\u{201D}'), ('\u{2018}', '\u{2019}')] {
        if let Some(inner) = trimmed
            .strip_prefix(open)
            .and_then(|s| s.strip_suffix(close))
        {
            return inner.to_string();
        }
    }
    trimmed.to_string()
}

pub(super) fn format_junos_token(tok: &str) -> String {
    if tok.is_empty()
        || tok
            .chars()
            .any(|c| c.is_whitespace() || c == '|' || c == ';')
    {
        format!("\"{tok}\"")
    } else {
        tok.to_string()
    }
}

#[derive(Default)]
pub(super) struct DeactivationTrieNode {
    terminal: bool,
    children: BTreeMap<String, Self>,
}

#[derive(Default)]
pub(super) struct DeactivationTrie {
    root: DeactivationTrieNode,
}

impl DeactivationTrie {
    pub(super) fn is_empty(&self) -> bool {
        !self.root.terminal && self.root.children.is_empty()
    }

    pub(super) fn insert(&mut self, prefix: &[Cow<'_, str>]) {
        if prefix.is_empty() {
            return;
        }
        let mut node = &mut self.root;
        for tok in prefix {
            if node.terminal {
                return;
            }
            node = node.children.entry(tok.as_ref().to_string()).or_default();
        }
        node.terminal = true;
        node.children.clear();
    }

    pub(super) fn remove_prefix(&mut self, prefix: &[Cow<'_, str>]) {
        if prefix.is_empty() || self.is_empty() {
            return;
        }
        Self::remove_prefix_rec(&mut self.root, prefix);
    }

    fn remove_prefix_rec(node: &mut DeactivationTrieNode, prefix: &[Cow<'_, str>]) -> bool {
        let Some((first, rest)) = prefix.split_first() else {
            node.terminal = false;
            node.children.clear();
            return true;
        };
        if let Some(child) = node.children.get_mut(first.as_ref()) {
            let empty = Self::remove_prefix_rec(child, rest);
            if empty {
                node.children.remove(first.as_ref());
            }
        }
        !node.terminal && node.children.is_empty()
    }

    pub(super) fn matches(&self, path: &[Cow<'_, str>]) -> bool {
        if self.is_empty() {
            return false;
        }
        let mut node = &self.root;
        for tok in path {
            let Some(child) = node.children.get(tok.as_ref()) else {
                return false;
            };
            if child.terminal {
                return true;
            }
            node = child;
        }
        false
    }
}

pub(super) fn collect_deactivated_prefixes(tree: &Tree) -> DeactivationTrie {
    let mut deactivated = DeactivationTrie::default();
    let mut tokens: Vec<Cow<'_, str>> = Vec::with_capacity(12);
    for child_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(child_id).filter(|n| n.is_leaf()) else {
            continue;
        };
        let eff = node.text.trim();
        let eff = eff.strip_prefix("set ").unwrap_or(eff);
        let (is_deact, rest) = if let Some(r) = eff.strip_prefix("deactivate ") {
            (true, r)
        } else if let Some(r) = eff.strip_prefix("activate ") {
            (false, r)
        } else {
            continue;
        };
        tokenize_junos_line_into(rest, &mut tokens);
        if tokens.is_empty() {
            continue;
        }
        if is_deact {
            deactivated.insert(&tokens);
        } else {
            deactivated.remove_prefix(&tokens);
        }
    }
    deactivated
}

/// Parses a single `[...]` character class starting at `chars[start] == '['`.
/// Returns `(matched_chars, negated, next_index_after_closing_bracket)`.
pub(super) fn parse_junos_char_class(
    chars: &[char],
    start: usize,
) -> Option<(Vec<char>, bool, usize)> {
    if chars.get(start) != Some(&'[') {
        return None;
    }
    let mut idx = start + 1;
    let negated = matches!(chars.get(idx), Some('!' | '^'));
    if negated {
        idx += 1;
    }
    let mut allowed = Vec::new();
    while idx < chars.len() {
        let ch = chars[idx];
        if ch == ']' && (!allowed.is_empty() || idx > start + 1) {
            return Some((allowed, negated, idx + 1));
        }
        if ch == ',' {
            idx += 1;
            continue;
        }
        if chars.get(idx + 1) == Some(&'-')
            && let Some(&end_ch) = chars.get(idx + 2)
            && end_ch != ']'
        {
            for c in ch..=end_ch {
                push_unique(&mut allowed, c);
            }
            idx += 3;
        } else {
            push_unique(&mut allowed, ch);
            idx += 1;
        }
    }
    None
}

/// Evaluates a single `[...]` Junos character class starting at `pattern[start] == '['`
/// against `candidate_ch` with zero heap allocations.
/// Returns `Some((matched, next_byte_idx_after_closing_bracket))` if a valid closing `]` exists.
pub(super) fn match_junos_char_class(
    pattern: &str,
    start: usize,
    candidate_ch: char,
) -> Option<(bool, usize)> {
    if pattern.as_bytes().get(start) != Some(&b'[') {
        return None;
    }
    let mut idx = start + 1;
    let negated = matches!(pattern.as_bytes().get(idx), Some(b'!' | b'^'));
    if negated {
        idx += 1;
    }
    let mut matched_any = false;
    while idx < pattern.len() {
        let ch = pattern[idx..].chars().next()?;
        if ch == ']' && idx > start + 1 {
            let matched = if negated { !matched_any } else { matched_any };
            return Some((matched, idx + 1));
        }
        if ch == ',' {
            idx += 1;
            continue;
        }
        let after_ch = idx + ch.len_utf8();
        if pattern.as_bytes().get(after_ch) == Some(&b'-')
            && let Some(end_ch) = pattern[after_ch + 1..].chars().next()
            && end_ch != ']'
        {
            if ch <= candidate_ch && candidate_ch <= end_ch {
                matched_any = true;
            }
            idx = after_ch + 1 + end_ch.len_utf8();
        } else {
            if ch == candidate_ch {
                matched_any = true;
            }
            idx = after_ch;
        }
    }
    None
}

/// Iterative `O(|pattern| * |text|)` zero-allocation glob matcher supporting `*`, `?`,
/// and Junos `[...]` character classes.
pub(super) fn junos_wildcard_match_linear(pattern: &str, text: &str) -> bool {
    if !pattern.contains('[') {
        return hier_config_ir::firewall::wildcard_match(pattern, text);
    }
    let mut pat_pos = 0;
    let mut txt_pos = 0;
    let mut star_pat_pos: Option<usize> = None;
    let mut match_txt_pos = 0;

    while txt_pos < text.len() {
        let pat_ch = pattern[pat_pos..].chars().next();
        let txt_ch = text[txt_pos..].chars().next();
        match (pat_ch, txt_ch) {
            (Some('*'), _) => {
                star_pat_pos = Some(pat_pos);
                pat_pos += 1;
                match_txt_pos = txt_pos;
            }
            (Some('?'), Some(tc)) => {
                pat_pos += 1;
                txt_pos += tc.len_utf8();
            }
            (Some('['), Some(tc)) => {
                if let Some((matched, next_pos)) = match_junos_char_class(pattern, pat_pos, tc) {
                    if matched {
                        pat_pos = next_pos;
                        txt_pos += tc.len_utf8();
                        continue;
                    }
                } else if tc == '[' {
                    pat_pos += 1;
                    txt_pos += 1;
                    continue;
                }
                if let Some(sp) = star_pat_pos {
                    let Some(stc) = text[match_txt_pos..].chars().next() else {
                        return false;
                    };
                    match_txt_pos += stc.len_utf8();
                    txt_pos = match_txt_pos;
                    pat_pos = sp + 1;
                } else {
                    return false;
                }
            }
            (Some(pc), Some(tc)) if pc == tc => {
                pat_pos += pc.len_utf8();
                txt_pos += tc.len_utf8();
            }
            _ => {
                if let Some(sp) = star_pat_pos {
                    let Some(stc) = text[match_txt_pos..].chars().next() else {
                        return false;
                    };
                    match_txt_pos += stc.len_utf8();
                    txt_pos = match_txt_pos;
                    pat_pos = sp + 1;
                } else {
                    return false;
                }
            }
        }
    }

    while pattern[pat_pos..].starts_with('*') {
        pat_pos += 1;
    }

    pat_pos == pattern.len()
}

/// Matches `candidate` against a Junos wildcard/character-class pattern
/// (e.g. `xe-*/0/*`, `ge-0/0/[0-47]`, `ge-0/0/[0-3,5-7]`, `<*>`).
#[must_use]
pub fn junos_wildcard_matches(pattern: &str, candidate: &str) -> bool {
    let stripped = pattern
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(pattern);
    junos_wildcard_match_linear(stripped, candidate)
}

/// Expands a bounded Junos character-class interface pattern (e.g. `ge-0/0/[0-47]`)
/// into concrete interface names when it contains `[...]` and no unbounded `*`/`?`.
pub(super) fn expand_junos_char_class_pattern(pattern: &str) -> Vec<String> {
    if pattern.contains('*') || pattern.contains('?') || !pattern.contains('[') {
        return Vec::new();
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut results = vec![String::new()];
    let mut idx = 0;
    while idx < chars.len() {
        if chars[idx] == '['
            && let Some((allowed, negated, next_idx)) = parse_junos_char_class(&chars, idx)
        {
            if negated || allowed.is_empty() {
                return Vec::new();
            }
            let mut next_results = Vec::new();
            for prefix in &results {
                for &ch in &allowed {
                    if next_results.len() >= 512 {
                        return Vec::new();
                    }
                    let mut s = prefix.clone();
                    s.push(ch);
                    next_results.push(s);
                }
            }
            results = next_results;
            idx = next_idx;
        } else {
            for s in &mut results {
                s.push(chars[idx]);
            }
            idx += 1;
        }
    }
    results
}

/// Default Junos IS-IS BFD multiplier when `bfd-liveness-detection` is enabled (#1607).
pub const JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER: u8 = 3;

/// Default Junos IS-IS interface DIS priority (#1606).
pub const JUNOS_ISIS_DEFAULT_PRIORITY: u8 = 64;

/// Default Junos IS-IS hold time in seconds: 9s for DIS on broadcast, 27s for P2P / non-DIS (#1606).
#[must_use]
pub const fn junos_isis_default_hold_time_secs(is_dis: bool) -> u32 {
    if is_dis { 9 } else { 27 }
}

/// Parses a Junos DSCP token (numeric `0..=63` or standard alias like `ef`, `af11`, `cs6`, `be`) (#7950).
#[must_use]
pub fn parse_junos_dscp(raw: &str) -> Option<u8> {
    const ALIASES: &[(&str, u8)] = &[
        ("be", 0),
        ("default", 0),
        ("cs0", 0),
        ("cs1", 8),
        ("af11", 10),
        ("af12", 12),
        ("af13", 14),
        ("cs2", 16),
        ("af21", 18),
        ("af22", 20),
        ("af23", 22),
        ("cs3", 24),
        ("af31", 26),
        ("af32", 28),
        ("af33", 30),
        ("cs4", 32),
        ("af41", 34),
        ("af42", 36),
        ("af43", 38),
        ("cs5", 40),
        ("ef", 46),
        ("cs6", 48),
        ("cs7", 56),
    ];
    if let Ok(num) = raw.parse::<u8>() {
        return (num <= 63).then_some(num);
    }
    ALIASES
        .iter()
        .find_map(|&(k, v)| raw.eq_ignore_ascii_case(k).then_some(v))
}

pub(super) fn is_junos_community_regex_expr(expr: &str) -> bool {
    let has_non_dot_meta = expr.chars().any(|c| {
        matches!(
            c,
            '*' | '?' | '+' | '[' | ']' | '(' | ')' | '^' | '$' | '|' | '_' | '\\'
        )
    });
    if has_non_dot_meta {
        return true;
    }
    if !expr.contains('.') {
        return false;
    }
    // IPv4-admin extended communities such as `target:192.0.2.1:100` or `192.0.2.1:100`
    // contain dots in the IPv4 administrator field and are literal communities, not regexes.
    !expr
        .split(':')
        .filter(|seg| seg.contains('.'))
        .all(|seg| seg.parse::<Ipv4Addr>().is_ok())
}

/// Translates a Junos BGP community member regex/wildcard expression into a Rust regex
/// suitable for both standalone `regex::Regex` matching and [`CommunityList::matches`] (#1792).
///
/// Handles:
/// - Wildcard fields (`65001:*`, `*:100`, `*:*`, `target:65001:*`) -> `[^:\s]+`
/// - Underscore delimiters (`_`) -> `(?:^|\s|$)` (space-free so expanded term splitting stays intact)
/// - Character classes (`[0-9]`, `[1-3]`), alternation (`(100|200)`), and anchors (`^`, `$`)
#[must_use]
pub fn translate_junos_community_regex(expr: &str) -> String {
    // Fast path for pure colon-delimited wildcard expressions without regex syntax
    // (e.g. `65001:*`, `*:100`, `*:*`, `target:65001:*`).
    let has_regex_meta = expr.chars().any(|c| {
        matches!(
            c,
            '?' | '+' | '[' | '(' | '^' | '$' | '|' | '.' | '_' | '\\'
        )
    });
    if !has_regex_meta && expr.contains('*') {
        let translated_fields: Vec<String> = expr
            .split(':')
            .map(|field| {
                if field == "*" {
                    r"[^:\s]+".to_string()
                } else if field.contains('*') {
                    field.replace('*', r"[^:\s]*")
                } else {
                    field.to_string()
                }
            })
            .collect();
        return format!(r"(?:^|\s){}(?:\s|$)", translated_fields.join(":"));
    }

    let chars: Vec<char> = expr.chars().collect();
    let mut out = String::with_capacity(expr.len() + 16);
    let mut in_bracket = false;
    let mut escaped = false;

    for (idx, &ch) in chars.iter().enumerate() {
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
            continue;
        }
        if ch == ']' && in_bracket {
            in_bracket = false;
            out.push(ch);
            continue;
        }
        if !in_bracket && ch == '_' {
            out.push_str(r"(?:^|\s|$)");
            continue;
        }
        if !in_bracket && ch == '*' {
            let prev = idx.checked_sub(1).and_then(|p| chars.get(p).copied());
            let is_standalone_wildcard = matches!(prev, None | Some(':' | '^' | '(' | '|' | '_'));
            if is_standalone_wildcard {
                out.push_str(r"[^:\s]+");
                continue;
            }
        }
        out.push(ch);
    }

    out
}

pub(super) fn parse_junos_port_range(raw: &str) -> Option<PortRange> {
    if let Some((start_str, end_str)) = raw.split_once('-') {
        let start = canonicalize_port_token_cow(start_str).parse::<u16>().ok()?;
        let end = canonicalize_port_token_cow(end_str).parse::<u16>().ok()?;
        PortRange::new(start, end).ok()
    } else {
        let port = canonicalize_port_token_cow(raw).parse::<u16>().ok()?;
        Some(PortRange::single(port))
    }
}

pub(super) const TCP_FLAG_NAMES: &[(u8, &str)] = &[
    (TcpFlags::SYN, "syn"),
    (TcpFlags::ACK, "ack"),
    (TcpFlags::FIN, "fin"),
    (TcpFlags::RST, "rst"),
    (TcpFlags::PSH, "psh"),
    (TcpFlags::URG, "urg"),
];

pub(super) fn parse_junos_tcp_flags(raw: &str) -> Option<TcpFlags> {
    let mut bits = 0_u8;
    for part in raw.split('|') {
        let p = part.trim();
        let bit = TCP_FLAG_NAMES
            .iter()
            .find_map(|&(b, n)| p.eq_ignore_ascii_case(n).then_some(b))?;
        bits |= bit;
    }
    (bits != 0).then(|| TcpFlags::require_all(bits))
}

pub(super) fn format_junos_tcp_flags(flags: TcpFlags) -> Option<String> {
    let bits = flags.value & flags.mask;
    let names: Vec<&str> = TCP_FLAG_NAMES
        .iter()
        .filter_map(|&(bit, name)| (bits & bit != 0).then_some(name))
        .collect();
    (!names.is_empty()).then(|| names.join("|"))
}

pub(super) fn extract_trailing_digits(s: &str) -> Option<&str> {
    let idx = s.rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + 1);
    let digits = &s[idx..];
    (!digits.is_empty()).then_some(digits)
}

// ---------------------------------------------------------------------------
// Junos Routing lowering, finalization, and emission (OSPF, BGP, Policies)
// ---------------------------------------------------------------------------

/// Applies Junos `apply-groups` inheritance in exact precedence order:
/// explicit global config > first group in `apply-groups` > subsequent groups (#3437, #6411).
pub(super) fn apply_junos_groups(state: &JunosLowerState, model: &mut NeutralConfig) {
    let all_ifaces: Vec<String> = model.interfaces.keys().cloned().collect();
    for group_name in &state.global_apply_groups {
        if let Some(stmts) = state.groups.get(group_name) {
            apply_group_statements(stmts, &all_ifaces, true, model);
        }
    }
    for (target_iface, group_names) in &state.iface_apply_groups {
        let targets: Vec<String> = model
            .interfaces
            .keys()
            .filter(|name| {
                name.as_str() == target_iface
                    || name
                        .strip_prefix(target_iface.as_str())
                        .is_some_and(|rest| rest.starts_with('.'))
            })
            .cloned()
            .collect();
        for group_name in group_names {
            if let Some(stmts) = state.groups.get(group_name) {
                apply_group_statements(stmts, &targets, false, model);
            }
        }
    }
}

pub(super) fn apply_group_statements(
    stmts: &[Vec<String>],
    target_names: &[String],
    allow_global: bool,
    model: &mut NeutralConfig,
) {
    for stmt in stmts {
        let refs: Vec<&str> = stmt.iter().map(String::as_str).collect();
        match refs.as_slice() {
            ["system", "host-name", host] if allow_global => {
                model
                    .system
                    .hostname
                    .get_or_insert_with(|| (*host).to_string());
            }
            ["interfaces", if_pat, "mtu", mtu_s] => {
                if let Ok(mtu) = mtu_s.parse::<u32>() {
                    for name in target_names {
                        let phys = name.split_once('.').map_or(name.as_str(), |(p, _)| p);
                        let phys_has_mtu = phys != name.as_str()
                            && model.interfaces.get(phys).and_then(|p| p.mtu).is_some();
                        if !phys_has_mtu
                            && junos_wildcard_matches(if_pat, phys)
                            && let Some(iface) = model.interfaces.get_mut(name)
                            && iface.mtu.is_none()
                        {
                            iface.mtu = Some(mtu);
                        }
                    }
                }
            }
            ["interfaces", if_pat, "disable"] => {
                for name in target_names {
                    let phys = name.split_once('.').map_or(name.as_str(), |(p, _)| p);
                    if junos_wildcard_matches(if_pat, phys)
                        && let Some(iface) = model.interfaces.get_mut(name)
                    {
                        iface.enabled = Some(false);
                    }
                }
            }
            ["interfaces", if_pat, "unit", unit_pat, unit_rest @ ..] => {
                for name in target_names {
                    if let Some((phys, unit)) = name.split_once('.')
                        && junos_wildcard_matches(if_pat, phys)
                        && junos_wildcard_matches(unit_pat, unit)
                        && let Some(iface) = model.interfaces.get_mut(name)
                    {
                        match unit_rest {
                            ["disable"] => iface.enabled = Some(false),
                            ["mtu", mtu_s] | ["family", "inet", "mtu", mtu_s] => {
                                if iface.mtu.is_none()
                                    && let Ok(mtu) = mtu_s.parse::<u32>()
                                {
                                    iface.mtu = Some(mtu);
                                }
                            }
                            ["description", desc_parts @ ..]
                                if !desc_parts.is_empty() && iface.description.is_none() =>
                            {
                                iface.set_description(clean_junos_description(desc_parts));
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Expands Junos `policy-options prefix-list <name> apply-path "<pattern>"` expressions
/// against all active `set` paths in the parsed configuration (#8577).
pub(super) fn expand_prefix_list_apply_paths(
    canonical_tree: &Tree,
    apply_paths: &[(String, String)],
    active_set_nodes: &[NodeId],
    model: &mut NeutralConfig,
) {
    if apply_paths.is_empty() || active_set_nodes.is_empty() {
        return;
    }
    let mut tok_buf: Vec<Cow<'_, str>> = Vec::with_capacity(16);
    for (pl_name, raw_pattern) in apply_paths {
        let pat_tokens: Vec<&str> = raw_pattern.split_ascii_whitespace().collect();
        if pat_tokens.is_empty() {
            continue;
        }
        let mut discovered: BTreeSet<IpPrefix> = BTreeSet::new();
        for &node_id in active_set_nodes {
            let Some(node) = canonical_tree.get(node_id) else {
                continue;
            };
            tokenize_junos_line_into(node.text.trim(), &mut tok_buf);
            let set_path = tok_buf.get(1..).unwrap_or_default();
            if set_path.len() >= pat_tokens.len()
                && pat_tokens
                    .iter()
                    .zip(set_path)
                    .all(|(p, s)| junos_wildcard_matches(p, s.as_ref()))
                && let Some(pfx) = parse_ip_prefix(set_path[pat_tokens.len() - 1].as_ref())
            {
                discovered.insert(pfx);
            }
        }
        let pl = ensure_prefix_list(model, pl_name);
        for pfx in discovered {
            if !pl.entries.iter().any(|e| e.prefix == pfx) {
                pl.entries.push(PrefixListEntry {
                    sequence: None,
                    action: AclAction::Permit,
                    prefix: pfx,
                    min_prefix_len: None,
                    max_prefix_len: None,
                });
            }
        }
    }
}
