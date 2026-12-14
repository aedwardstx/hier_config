//! Tolerant real-world configuration preprocessor and IOS-XR platform detection.
//!
//! Normalizes benign real-world configuration quirks that would otherwise cause
//! [`hier_config_core::Tree::from_str`] to fail with `DuplicateChild` or leave
//! unterminated banners open, and detects Cisco IOS-XR configurations misclassified
//! as classic Cisco IOS.

use hier_config_core::Platform;
use std::collections::{HashMap, HashSet};

/// Upgrades [`Platform::CiscoIos`] to [`Platform::CiscoXr`] when Cisco IOS-XR
/// RPL or header markers (`end-set`, `end-policy`, `!! IOS XR Configuration`)
/// are present in `text`.
///
/// All other [`Platform`] values are returned unchanged.
#[must_use]
pub fn detect_platform_override(platform: Platform, text: &str) -> Platform {
    if platform != Platform::CiscoIos {
        return platform;
    }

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

/// Preprocesses raw configuration text so real-world quirks parse cleanly with
/// [`hier_config_core::Tree::from_str`].
///
/// Transformations performed:
/// - **Cisco NX-OS**: merges repeated top-level `vsan database` blocks (keeping
///   unique children in encounter order) and deduplicates repeated top-level
///   `snmp-server enable traps ...` lines.
/// - **Cisco IOS**: deduplicates repeated top-level
///   `ipv6 neighbor tracking auto-source override` lines.
/// - **All platforms**: disambiguates repeated redaction placeholder lines
///   (e.g. `*:redacted ...`, `<REDACTED>`, `[REDACTED]`) within the same
///   parent scope by appending a unique occurrence suffix (`#1`, `#2`, ...).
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

fn merge_benign_duplicates(platform: Platform, raw_lines: &[&str]) -> Vec<String> {
    let mut merged: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut banner = BannerTracker::default();
    let mut first_vsan_idx: Option<usize> = None;
    let mut vsan_children: Vec<String> = Vec::new();
    let mut vsan_child_seen: HashSet<String> = HashSet::new();
    let mut seen_top_lines: HashSet<String> = HashSet::new();

    let mut i = 0;
    while i < raw_lines.len() {
        let line = raw_lines[i];
        if banner.in_banner {
            merged.push(line.to_string());
            banner.feed_line(line);
            i += 1;
            continue;
        }

        let trimmed = line.trim();
        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');

        if is_top_level && banner.check_start(trimmed) {
            merged.push(line.to_string());
            i += 1;
            continue;
        }

        if platform == Platform::CiscoNxos && is_top_level && trimmed == "vsan database" {
            let (block_children, next_idx) = collect_indented_block(raw_lines, i + 1);
            if first_vsan_idx.is_none() {
                first_vsan_idx = Some(merged.len());
                merged.push(line.to_string());
            }
            for child in block_children {
                if vsan_child_seen.insert(child.trim().to_string()) {
                    vsan_children.push(child.to_string());
                }
            }
            i = next_idx;
            continue;
        }

        if is_top_level && is_deduped_top_level_line(platform, trimmed) {
            if seen_top_lines.insert(trimmed.to_string()) {
                merged.push(line.to_string());
            }
            i += 1;
            continue;
        }

        merged.push(line.to_string());
        i += 1;
    }

    if let Some(vsan_pos) = first_vsan_idx
        && !vsan_children.is_empty()
    {
        let insert_at = vsan_pos + 1;
        merged.splice(insert_at..insert_at, vsan_children);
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
    lower.starts_with("*:redacted")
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
