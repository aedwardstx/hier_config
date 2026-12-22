//! Tolerant real-world configuration preprocessor and IOS-XR platform detection.
//!
//! Normalizes benign real-world configuration quirks that would otherwise cause
//! [`hier_config_core::Tree::from_str`] to fail with `DuplicateChild` or leave
//! unterminated banners open, and detects Cisco IOS-XR configurations misclassified
//! as classic Cisco IOS.

use hier_config_core::Platform;
use std::collections::{HashMap, HashSet};

/// Upgrades misclassified platform inputs based on unambiguous syntax markers:
/// - [`Platform::CiscoIos`] -> [`Platform::CiscoXr`] when Cisco IOS-XR RPL or
///   header markers (`end-set`, `end-policy`, `!! IOS XR Configuration`) are
///   present in `text`.
/// - [`Platform::ArubaAoscx`] -> [`Platform::HpProcurve`] when `ProCurve` /
///   ArubaOS-Switch markers (`configuration editor; created on release` or a
///   top-level `vlan <id>` block followed by indented `untagged ` /
///   `no untagged `) are present in `text`.
///
/// All other [`Platform`] values are returned unchanged.
#[must_use]
pub fn detect_platform_override(platform: Platform, text: &str) -> Platform {
    match platform {
        Platform::CiscoIos => {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed == "end-set"
                    || trimmed == "end-policy"
                    || trimmed.starts_with("!! IOS XR Configuration")
                {
                    return Platform::CiscoXr;
                }
            }
            platform
        }
        Platform::ArubaAoscx => {
            let mut in_vlan_block = false;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed
                    .to_ascii_lowercase()
                    .contains("configuration editor; created on release")
                {
                    return Platform::HpProcurve;
                }
                let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');
                if is_top_level {
                    if let Some(rest) = trimmed.strip_prefix("vlan ")
                        && let Ok(vid) = rest.trim().parse::<u16>()
                        && (1..=4094).contains(&vid)
                    {
                        in_vlan_block = true;
                    } else if !trimmed.is_empty() {
                        in_vlan_block = false;
                    }
                } else if in_vlan_block
                    && (trimmed.starts_with("untagged ") || trimmed.starts_with("no untagged "))
                {
                    return Platform::HpProcurve;
                }
            }
            platform
        }
        _ => platform,
    }
}

/// Preprocesses raw configuration text so real-world quirks parse cleanly with
/// [`hier_config_core::Tree::from_str`].
///
/// Transformations performed:
/// - **Cisco NX-OS**: merges repeated top-level `vsan database` and
///   `interface ...` blocks (keeping unique children in encounter order) and
///   deduplicates repeated top-level `snmp-server enable traps ...` lines.
/// - **Cisco IOS**: deduplicates repeated top-level
///   `ipv6 neighbor tracking auto-source override` lines.
/// - **Cisco IOS-XR**: deduplicates identical lines inside `prefix-set` blocks.
/// - **All platforms**: disambiguates repeated redaction placeholder lines
///   (e.g. `*:redacted ...`, `<prefix>:redacted ...`, `<REDACTED>`,
///   `[REDACTED]`) at any indentation depth within the same parent scope by
///   appending a unique occurrence suffix (`#1`, `#2`, ...).
/// - **All platforms**: closes an unterminated `banner ...` block at EOF by
///   appending its closing delimiter.
#[must_use]
pub fn preprocess_config_text(platform: Platform, text: &str) -> String {
    let raw_lines: Vec<&str> = text.lines().collect();
    let mut merged = merge_benign_duplicates(platform, &raw_lines);

    // Pass 2: Disambiguate repeated redaction placeholder lines within the same
    // parent scope by appending ` #1`, ` #2`, ...
    disambiguate_redaction_lines(&mut merged);

    let mut out = merged.join("\n");
    if text.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn is_deduped_top_level_line(platform: Platform, trimmed: &str) -> bool {
    (platform == Platform::CiscoNxos && trimmed.starts_with("snmp-server enable traps"))
        || (platform == Platform::CiscoIos
            && trimmed == "ipv6 neighbor tracking auto-source override")
        || (platform == Platform::JuniperJunos && trimmed.starts_with("set "))
}

fn is_mergeable_nxos_block(platform: Platform, trimmed: &str) -> bool {
    platform == Platform::CiscoNxos
        && (trimmed == "vsan database" || trimmed.starts_with("interface "))
}

enum OutputItem {
    Line(String),
    Block(usize),
}

struct MergedBlock {
    header: String,
    base_indent: Option<usize>,
    children: Vec<String>,
    seen: HashSet<(Option<String>, String)>,
}

impl MergedBlock {
    fn new(header: String) -> Self {
        Self {
            header,
            base_indent: None,
            children: Vec::new(),
            seen: HashSet::new(),
        }
    }

    fn extend_children(&mut self, block_children: &[&str]) {
        if self.base_indent.is_none() {
            self.base_indent = block_children.iter().map(|c| leading_indent(c)).min();
        }
        let base_indent = self.base_indent.unwrap_or(0);
        let mut current_direct_child: Option<String> = None;

        for &child in block_children {
            let child_trimmed = child.trim();
            let indent = leading_indent(child);
            if indent <= base_indent {
                current_direct_child = Some(child_trimmed.to_string());
                if is_redaction_placeholder(child_trimmed)
                    || self.seen.insert((None, child_trimmed.to_string()))
                {
                    self.children.push(child.to_string());
                }
            } else if is_redaction_placeholder(child_trimmed)
                || self
                    .seen
                    .insert((current_direct_child.clone(), child_trimmed.to_string()))
            {
                self.children.push(child.to_string());
            }
        }
    }
}

fn collect_indented_block<'a>(raw_lines: &[&'a str], start: usize) -> (Vec<&'a str>, usize) {
    let mut j = start;
    let mut children = Vec::new();
    while j < raw_lines.len() {
        let next = raw_lines[j];
        if next.trim().is_empty() {
            j += 1;
            continue;
        }
        if next.starts_with(' ') || next.starts_with('\t') {
            children.push(next);
            j += 1;
        } else {
            break;
        }
    }
    (children, j)
}

fn collect_deduped_prefix_set(
    raw_lines: &[&str],
    start: usize,
    plan: &mut Vec<OutputItem>,
) -> usize {
    let mut i = start;
    let mut seen_entries: HashSet<String> = HashSet::new();
    while i < raw_lines.len() {
        let next = raw_lines[i];
        let next_trimmed = next.trim();
        let next_top_level = !next.starts_with(' ') && !next.starts_with('\t');
        if next_top_level && next_trimmed == "end-set" {
            plan.push(OutputItem::Line(next.to_string()));
            i += 1;
            break;
        }
        if next_trimmed.is_empty() {
            plan.push(OutputItem::Line(next.to_string()));
            i += 1;
            continue;
        }
        if next_top_level {
            break;
        }
        if is_redaction_placeholder(next_trimmed) || seen_entries.insert(next_trimmed.to_string()) {
            plan.push(OutputItem::Line(next.to_string()));
        }
        i += 1;
    }
    i
}

fn merge_benign_duplicates(platform: Platform, raw_lines: &[&str]) -> Vec<String> {
    let mut plan: Vec<OutputItem> = Vec::with_capacity(raw_lines.len());
    let mut blocks: Vec<MergedBlock> = Vec::new();
    let mut block_by_header: HashMap<String, usize> = HashMap::new();
    let mut banner = BannerTracker::default();
    let mut seen_top_lines: HashSet<String> = HashSet::new();

    let mut i = 0;
    while i < raw_lines.len() {
        let line = raw_lines[i];
        if banner.in_banner {
            plan.push(OutputItem::Line(line.to_string()));
            banner.feed_line(line);
            i += 1;
            continue;
        }

        let trimmed = line.trim();
        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');

        if is_top_level && banner.check_start(trimmed) {
            plan.push(OutputItem::Line(line.to_string()));
            i += 1;
            continue;
        }

        if is_top_level && is_mergeable_nxos_block(platform, trimmed) {
            let (block_children, next_idx) = collect_indented_block(raw_lines, i + 1);
            let block_idx = if let Some(&existing_idx) = block_by_header.get(trimmed) {
                existing_idx
            } else {
                let idx = blocks.len();
                blocks.push(MergedBlock::new(line.to_string()));
                block_by_header.insert(trimmed.to_string(), idx);
                plan.push(OutputItem::Block(idx));
                idx
            };
            blocks[block_idx].extend_children(&block_children);
            i = next_idx;
            continue;
        }

        if is_top_level
            && matches!(platform, Platform::CiscoXr | Platform::CiscoIos)
            && trimmed.starts_with("prefix-set ")
        {
            plan.push(OutputItem::Line(line.to_string()));
            i = collect_deduped_prefix_set(raw_lines, i + 1, &mut plan);
            continue;
        }

        if is_top_level && is_deduped_top_level_line(platform, trimmed) {
            if seen_top_lines.insert(trimmed.to_string()) {
                plan.push(OutputItem::Line(line.to_string()));
            }
            i += 1;
            continue;
        }

        plan.push(OutputItem::Line(line.to_string()));
        i += 1;
    }

    let mut merged: Vec<String> = Vec::with_capacity(raw_lines.len());
    for item in plan {
        match item {
            OutputItem::Line(line) => merged.push(line),
            OutputItem::Block(idx) => {
                let block = &mut blocks[idx];
                merged.push(std::mem::take(&mut block.header));
                merged.append(&mut block.children);
            }
        }
    }

    if banner.in_banner {
        merged.push(banner.closing_delimiter());
    }

    merged
}

/// Returns `true` if `trimmed` is a redaction placeholder line that may be
/// repeated verbatim in scrubbed configurations.
fn is_redaction_placeholder(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.contains(":redacted")
        || lower.starts_with("*redacted*")
        || lower == "redacted"
        || lower.contains("<redacted>")
        || lower.contains("[redacted]")
}

/// Appends ` #1`, ` #2`, ... to redaction placeholder lines that appear more
/// than once within the same parent section scope.
fn disambiguate_redaction_lines(lines: &mut [String]) {
    let mut scope_ids: Vec<usize> = Vec::with_capacity(lines.len());
    let mut counts: HashMap<(usize, String), usize> = HashMap::new();

    // Stack of `(indent, scope_id)`. Root scope is `0` at virtual indent `-1`.
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut next_scope_id: usize = 1;
    let mut banner = BannerTracker::default();

    for line in lines.iter() {
        if banner.in_banner {
            scope_ids.push(usize::MAX);
            banner.feed_line(line);
            continue;
        }

        let trimmed = line.trim();
        let indent = leading_indent(line);

        if indent == 0 && banner.check_start(trimmed) {
            scope_ids.push(usize::MAX);
            continue;
        }

        if trimmed.is_empty() || trimmed == "!" {
            if trimmed == "!" && indent == 0 {
                stack.clear();
            }
            scope_ids.push(usize::MAX);
            continue;
        }

        while let Some(&(top_indent, _)) = stack.last() {
            if indent <= top_indent {
                stack.pop();
            } else {
                break;
            }
        }
        let parent_scope = stack.last().map_or(0, |&(_, id)| id);
        scope_ids.push(parent_scope);

        let my_scope = next_scope_id;
        next_scope_id += 1;
        stack.push((indent, my_scope));

        if is_redaction_placeholder(trimmed) {
            *counts
                .entry((parent_scope, trimmed.to_string()))
                .or_insert(0) += 1;
        }
    }

    let mut seen: HashMap<(usize, String), usize> = HashMap::new();
    for (line, &scope) in lines.iter_mut().zip(scope_ids.iter()) {
        if scope == usize::MAX {
            continue;
        }
        let trimmed = line.trim();
        if !is_redaction_placeholder(trimmed) {
            continue;
        }
        let key = (scope, trimmed.to_string());
        if counts.get(&key).copied().unwrap_or(0) > 1 {
            let occ = seen.entry(key).or_insert(0);
            *occ += 1;
            let trimmed_end = line.trim_end();
            *line = format!("{trimmed_end} #{occ}");
        }
    }
}

fn leading_indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

#[derive(Default)]
struct BannerTracker {
    in_banner: bool,
    raw_delim: String,
    end_lines: HashSet<String>,
    end_contains: Vec<String>,
}

impl BannerTracker {
    fn check_start(&mut self, trimmed: &str) -> bool {
        if !trimmed.starts_with("banner ") || trimmed == "banner motd ##" {
            return false;
        }
        self.in_banner = true;
        self.raw_delim.clear();
        self.end_lines.clear();
        self.end_contains.clear();

        let words: Vec<&str> = trimmed.split_whitespace().collect();
        if let Some(&delim) = words.get(2)
            && !delim.is_empty()
        {
            self.raw_delim = delim.to_string();
            self.end_contains.push(delim.to_string());
            if delim.starts_with('"') {
                self.end_contains.push("\"".to_string());
            }
            self.end_lines.insert(delim.chars().take(1).collect());
            self.end_lines.insert(delim.chars().take(2).collect());
        }
        true
    }

    fn feed_line(&mut self, raw_line: &str) {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('^')
            || (self.raw_delim.is_empty() && trimmed == "EOF")
            || self.end_lines.contains(trimmed)
            || self.end_contains.iter().any(|c| trimmed.contains(c))
        {
            self.in_banner = false;
            self.raw_delim.clear();
            self.end_lines.clear();
            self.end_contains.clear();
        }
    }

    fn closing_delimiter(&self) -> String {
        if self.raw_delim.is_empty() {
            "^C".to_string()
        } else if self.raw_delim.starts_with('"') {
            "\"".to_string()
        } else {
            self.raw_delim.clone()
        }
    }
}
