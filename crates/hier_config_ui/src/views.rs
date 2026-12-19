//! Leptos 0.8 SSR views for the `hier_config` Studio UI.

#![allow(clippy::cognitive_complexity)]

use hier_config_server::{
    Capability, DatasetCatalogEntry, DatasetKind, DeviceModelResponse, FleetHealthResponse,
    Principal, QuestionResponse, SUPPORTED_QUESTIONS, SnapshotSummary, StageDiffResponse,
    StageRemediationResponse, TranslateDeviceResponse,
};
use hier_config_viz::{CANVAS_RENDER_NODE_THRESHOLD, GroupBy, LayoutMode, Lens, VisualGraph};
use leptos::prelude::*;

use crate::assets::{STUDIO_CSS, STUDIO_JS};
use crate::state::{AssertionItem, NEUTRAL_DOMAINS, StudioQuery, url_encode};

const UI_PAGE_SIZE: usize = 100;
const LARGE_FLEET_UI_THRESHOLD: usize = 200;
const MAX_SSR_CLI_LINES: usize = 2_000;
const MAX_SSR_HEALTH_COHORTS: usize = 50;
const MAX_SSR_HEALTH_MEMBERS_PER_COHORT: usize = 20;
const MAX_SSR_HEALTH_SNOWFLAKES: usize = 50;
const MAX_SSR_JSON_PREVIEW_BYTES: usize = 16 * 1024;

fn format_count(n: usize) -> String {
    let raw = n.to_string();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    for (idx, ch) in raw.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn paginate_devices(
    devices: &[String],
    device_q: Option<&str>,
    page: usize,
) -> (Vec<String>, usize, usize) {
    let needle = device_q
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let filtered: Vec<&String> = devices
        .iter()
        .filter(|d| {
            needle
                .as_deref()
                .is_none_or(|n| d.to_ascii_lowercase().contains(n))
        })
        .collect();
    let total = filtered.len();
    let total_pages = total.div_ceil(UI_PAGE_SIZE).max(1);
    let clamped_page = page.clamp(1, total_pages);
    let start = (clamped_page - 1) * UI_PAGE_SIZE;
    let slice = filtered
        .into_iter()
        .skip(start)
        .take(UI_PAGE_SIZE)
        .cloned()
        .collect();
    (slice, total, total_pages)
}

/// Complete view-model passed to the Leptos SSR root component.
#[derive(Debug, Clone)]
pub struct StudioPageData {
    /// Authenticated caller principal.
    pub principal: Principal,
    /// Global `--read-only` flag.
    pub read_only: bool,
    /// Whether `--diag-mode` / `--diag-log` diagnostics capture is active.
    pub diag_enabled: bool,
    /// Current count of captured diagnostic events in the ring buffer.
    pub diag_count: usize,
    /// Sanitized JSONL log file path on disk, if configured.
    pub diag_log_path: Option<String>,
    /// URL query state.
    pub query: StudioQuery,
    /// All currently loaded snapshots.
    pub snapshots: Vec<SnapshotSummary>,
    /// All discoverable `examples/` and `testdata/scenarios/native/*.json` datasets.
    pub catalog: Vec<DatasetCatalogEntry>,
    /// Currently selected snapshot summary (if any).
    pub active_snapshot: Option<SnapshotSummary>,
    /// Device Explorer model payload (when on `explorer` tab).
    pub device_model: Option<DeviceModelResponse>,
    /// Cross-vendor `translate_to()` preview (when requested).
    pub translation: Option<TranslateDeviceResponse>,
    /// Question Workbench result (when on `workbench` tab).
    pub question_result: Option<QuestionResponse>,
    /// Projected `VisualGraph` + SVG (when on `topology` tab).
    pub graph: Option<VisualGraph>,
    /// Optional concrete trace / policy-path JSON summary.
    pub trace_summary: Option<String>,
    /// Optional What-If stage diff & remediation result.
    pub stage_result: Option<(StageDiffResponse, StageRemediationResponse)>,
    /// Fleet Health Dashboard aggregate (when on `health` tab).
    pub fleet_health: Option<FleetHealthResponse>,
    /// Pass / Fail assertions evaluated for the `assertions` tab (failing first).
    pub assertions: Vec<AssertionItem>,
    /// Optional user-facing status/error banner.
    pub banner: Option<String>,
}

fn extract_table_raw(
    table: &serde_json::Value,
    limit: Option<usize>,
) -> (Vec<String>, Vec<Vec<serde_json::Value>>, usize) {
    let cols: Vec<String> = table
        .get("columns")
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|c| c.get("name").and_then(serde_json::Value::as_str))
                .map(ToString::to_string)
                .collect()
        });
    let raw_rows = table
        .get("rows")
        .and_then(serde_json::Value::as_array)
        .map_or_default(Vec::as_slice);
    let total_rows = raw_rows.len();
    let take_n = limit.map_or(total_rows, |l| l.min(total_rows));
    let rows = raw_rows
        .iter()
        .take(take_n)
        .map(|row| {
            let obj = row.get("values").unwrap_or(row);
            cols.iter()
                .map(|c| obj.get(c).cloned().unwrap_or(serde_json::Value::Null))
                .collect()
        })
        .collect();
    (cols, rows, total_rows)
}

pub(crate) fn extract_table_cells(table: &serde_json::Value) -> (Vec<String>, Vec<Vec<String>>) {
    let (cols, raw_rows, _) = extract_table_raw(table, None);
    let rows = raw_rows
        .into_iter()
        .map(|r| {
            r.into_iter()
                .map(|v| match v {
                    serde_json::Value::Null => String::new(),
                    serde_json::Value::String(s) => s,
                    other => other.to_string(),
                })
                .collect()
        })
        .collect();
    (cols, rows)
}

fn json_str<'a>(obj: &'a serde_json::Value, key: &str, default: &'a str) -> &'a str {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or(default)
}

fn json_pretty(val: &impl serde::Serialize, fallback: &str) -> String {
    serde_json::to_string_pretty(val).unwrap_or_else(|_| fallback.to_string())
}

fn json_pretty_bounded(val: &impl serde::Serialize, fallback: &str, max_bytes: usize) -> String {
    let raw = json_pretty(val, fallback);
    if raw.len() <= max_bytes {
        return raw;
    }
    let mut cut = max_bytes;
    while cut > 0 && !raw.is_char_boundary(cut) {
        cut -= 1;
    }
    format!(
        "{}\n… (truncated {} bytes; query REST API for full JSON)",
        &raw[..cut],
        raw.len().saturating_sub(cut)
    )
}

fn json_str_vec(obj: &serde_json::Value, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
}

const fn status_color(count: usize, nonzero_style: &'static str) -> &'static str {
    if count > 0 {
        nonzero_style
    } else {
        "color:var(--ok);"
    }
}

fn kpi_card(
    label: &'static str,
    value: String,
    sub: &'static str,
    id: Option<&'static str>,
    style: &'static str,
) -> impl IntoView + use<> {
    view! {
        <div class="kpi-card">
            <div class="kpi-label">{label}</div>
            <div class="kpi-value" id=id style=style>{value}</div>
            <div class="kpi-sub">{sub}</div>
        </div>
    }
}

fn empty_card(
    title: &'static str,
    body: &'static str,
    testid: Option<&'static str>,
) -> impl IntoView + use<> {
    view! { <div class="card" data-testid=testid><h2>{title}</h2><p class="muted">{body}</p></div> }
}

fn diff_box(
    label: &'static str,
    count: usize,
    cls: &'static str,
    style: &'static str,
) -> impl IntoView + use<> {
    view! { <div class=cls><div class="kpi-label">{label}</div><div class="kpi-value" style=style>{count}</div></div> }
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_redacted_html(raw: &str) -> String {
    if raw.contains("<REDACTED>") {
        let stripped = raw.replace("<REDACTED>", "");
        format!(
            "{}<span class=\"secret-badge\">🔒 REDACTED</span>",
            escape_html(&stripped)
        )
    } else {
        escape_html(raw)
    }
}

const fn is_primitive_json(v: &serde_json::Value) -> bool {
    matches!(
        v,
        serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_)
    )
}

fn humanize_key(k: &str) -> String {
    k.replace('_', " ")
}

fn push_kv_row(out: &mut String, key: &str, val_html: &str) {
    use std::fmt::Write as _;
    let _ = write!(
        out,
        "<span class=\"kv-key\">{}</span><span class=\"kv-val\">{val_html}</span>",
        escape_html(&humanize_key(key))
    );
}

fn raw_json_details_html(label: &str, raw_json: &str) -> String {
    format!(
        "<details class=\"sv-raw-toggle\"><summary class=\"muted\" style=\"cursor:pointer;font-size:11.5px;margin-top:6px;\">Raw JSON: {}</summary><pre style=\"max-height:220px;margin-top:6px;\">{}</pre></details>",
        escape_html(label),
        escape_html(raw_json)
    )
}

const VLAN_CHIP_THRESHOLD: usize = 12;
const INLINE_VLAN_RANGE_LIMIT: usize = 8;

/// Compresses a slice of VLAN IDs into sorted, deduplicated contiguous `(start, end)` ranges.
fn compress_vlan_ranges(vlans: &[u16]) -> Vec<(u16, u16)> {
    if vlans.is_empty() {
        return Vec::new();
    }
    let mut sorted = vlans.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut ranges = Vec::new();
    let mut start = sorted[0];
    let mut end = sorted[0];
    for &v in &sorted[1..] {
        if v != end.saturating_add(1) {
            ranges.push((start, end));
            start = v;
        }
        end = v;
    }
    ranges.push((start, end));
    ranges
}

fn format_vlan_range(start: u16, end: u16) -> String {
    if start == end {
        start.to_string()
    } else {
        format!("{start}\u{2013}{end}")
    }
}

/// Renders a set of VLAN IDs as clickable VLAN chips when small (`<= 12`), or compact
/// range pills + total count (with collapsible `<details>` when many disjoint ranges).
fn render_vlan_set_html(vlans: &[u16]) -> String {
    use std::fmt::Write as _;
    if vlans.is_empty() {
        return "<span class=\"muted\">—</span>".to_string();
    }
    let mut sorted = vlans.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let total = sorted.len();
    if total <= VLAN_CHIP_THRESHOLD {
        let mut out = String::from("<div class=\"sv-chips\">");
        for v in sorted {
            let _ = write!(
                out,
                "<button type=\"button\" class=\"drill-chip mono\" data-drill-kind=\"vlan\" data-drill-name=\"{v}\">{v}</button>"
            );
        }
        out.push_str("</div>");
        return out;
    }
    let ranges = compress_vlan_ranges(&sorted);
    let mut out = String::from("<div class=\"stp-ranges-wrap\"><div class=\"sv-chips\">");
    for &(s, e) in ranges.iter().take(INLINE_VLAN_RANGE_LIMIT) {
        let _ = write!(
            out,
            "<span class=\"pill mono\">{}</span>",
            format_vlan_range(s, e)
        );
    }
    let _ = write!(
        out,
        "<span class=\"muted mono\" style=\"font-size:11px;\">({} VLAN{})</span></div>",
        format_count(total),
        if total == 1 { "" } else { "s" }
    );
    if ranges.len() > INLINE_VLAN_RANGE_LIMIT {
        let all_csv = ranges
            .iter()
            .map(|&(s, e)| format_vlan_range(s, e))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(
            out,
            "<details class=\"stp-ranges-details\"><summary class=\"muted\" style=\"cursor:pointer;font-size:11px;\">Show all {} ranges ({} VLANs)</summary><div class=\"mono\" style=\"font-size:11px;margin-top:4px;word-break:break-word;\">{all_csv}</div></details>",
            ranges.len(),
            format_count(total)
        );
    }
    out.push_str("</div>");
    out
}

/// Renders `stp.vlan_priorities` grouped by priority value (ascending) with root-bridge
/// highlighting and contiguous VLAN range compression.
fn render_stp_vlan_priorities_html(
    prio_map: &serde_json::Map<String, serde_json::Value>,
) -> String {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    let mut by_prio: BTreeMap<u16, Vec<u16>> = BTreeMap::new();
    for (k, v) in prio_map {
        let Ok(vid) = k.parse::<u16>() else {
            continue;
        };
        let Some(prio) = v
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .or_else(|| v.as_str().and_then(|s| s.parse::<u16>().ok()))
        else {
            continue;
        };
        by_prio.entry(prio).or_default().push(vid);
    }
    if by_prio.is_empty() {
        return "<span class=\"muted\">—</span>".to_string();
    }

    let mut out =
        String::from("<div class=\"stp-prio-groups\" data-testid=\"stp-vlan-priorities\">");
    for (prio, vlans) in by_prio {
        let (cls, tag) = match prio {
            0..=4096 => ("pill-ok", " · Root"),
            8192 => ("pill-accent", " · Secondary"),
            32768 => ("", " · Default"),
            _ => ("pill-warn", ""),
        };
        let pill_cls = if cls.is_empty() {
            "pill mono".to_string()
        } else {
            format!("pill {cls} mono")
        };
        let _ = write!(
            out,
            "<div class=\"stp-prio-row\"><span class=\"{pill_cls}\">Priority {prio}{tag}</span>{}</div>",
            render_vlan_set_html(&vlans)
        );
    }
    out.push_str("</div>");
    out
}

fn render_named_structured_value(key: &str, val: &serde_json::Value, depth: usize) -> String {
    if key == "vlan_priorities"
        && let serde_json::Value::Object(prio_map) = val
    {
        return render_stp_vlan_priorities_html(prio_map);
    }
    if key == "allowed_vlans"
        && let serde_json::Value::Array(arr) = val
        && !arr.is_empty()
    {
        let parsed: Option<Vec<u16>> = arr
            .iter()
            .map(|item| {
                item.as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .or_else(|| item.as_str().and_then(|s| s.parse::<u16>().ok()))
            })
            .collect();
        if let Some(vlans) = parsed {
            return render_vlan_set_html(&vlans);
        }
    }
    render_structured_value(val, depth)
}

fn render_object_item_html(
    map: &serde_json::Map<String, serde_json::Value>,
    depth: usize,
) -> String {
    use std::fmt::Write as _;
    const PRIMARY_KEYS: &[&str] = &[
        "address",
        "host",
        "ip",
        "peer_ip",
        "list_name",
        "name",
        "prefix",
        "device",
        "node",
        "interface",
        "scope",
        "id",
        "rule",
        "seq",
        "sequence",
    ];
    let primary = PRIMARY_KEYS.iter().find_map(|&k| {
        map.get(k).and_then(|v| match v {
            serde_json::Value::String(s) if !s.is_empty() => Some((k, s.clone())),
            serde_json::Value::Number(n) => Some((k, n.to_string())),
            _ => None,
        })
    });
    let primary_key = primary.as_ref().map(|(k, _)| *k);
    let source_line = map
        .get("source_line")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty());

    let mut out = String::from("<div class=\"sv-item\">");
    let mut nested = String::new();
    let mut head_pills = String::new();
    for (k, v) in map {
        if primary_key == Some(k.as_str()) || k == "source_line" || v.is_null() {
            continue;
        }
        if primary.is_some() && is_primitive_json(v) {
            let txt = v
                .as_str()
                .map_or_else(|| v.to_string(), ToString::to_string);
            if !txt.is_empty() {
                let _ = write!(
                    head_pills,
                    "<span class=\"pill mono\">{}: {}</span>",
                    escape_html(&humanize_key(k)),
                    format_redacted_html(&txt)
                );
            }
        } else {
            push_kv_row(
                &mut nested,
                k,
                &render_named_structured_value(k, v, depth + 1),
            );
        }
    }
    if let Some((_, ref pval)) = primary {
        let _ = write!(
            out,
            "<div class=\"sv-item-head\"><span class=\"mono\"><strong>{}</strong></span>{head_pills}</div>",
            format_redacted_html(pval)
        );
    }
    if !nested.is_empty() {
        let _ = write!(out, "<div class=\"sv-kv\">{nested}</div>");
    }
    if let Some(src) = source_line {
        let _ = write!(
            out,
            "<div class=\"sv-source-line mono\">{}</div>",
            format_redacted_html(src)
        );
    }
    out.push_str("</div>");
    out
}

/// Recursively renders any `serde_json::Value` as clean structured HTML (chips, compact
/// item cards, named sub-cards, nested key-value grids) with zero raw JSON dumps.
#[allow(clippy::too_many_lines)]
pub(crate) fn render_structured_value(val: &serde_json::Value, depth: usize) -> String {
    if depth >= 6 {
        return match val {
            serde_json::Value::Array(a) => {
                format!("<span class=\"pill mono\">{} item(s)</span>", a.len())
            }
            serde_json::Value::Object(m) => {
                format!("<span class=\"pill mono\">{} field(s)</span>", m.len())
            }
            _ => format_redacted_html(&val.to_string()),
        };
    }
    match val {
        serde_json::Value::Null => "<span class=\"muted\">—</span>".to_string(),
        serde_json::Value::Bool(b) => {
            if *b {
                "<span class=\"pill pill-ok\">true</span>".to_string()
            } else {
                "<span class=\"pill\">false</span>".to_string()
            }
        }
        serde_json::Value::Number(n) => format!("<span class=\"mono\">{n}</span>"),
        serde_json::Value::String(s) => {
            if s.is_empty() {
                "<span class=\"muted\">—</span>".to_string()
            } else {
                format_redacted_html(s)
            }
        }
        serde_json::Value::Array(arr) => {
            use std::fmt::Write as _;
            if arr.is_empty() {
                return "<span class=\"muted\">—</span>".to_string();
            }
            if arr.iter().all(is_primitive_json) {
                let mut out = String::from("<div class=\"sv-chips\">");
                for item in arr {
                    let txt = item
                        .as_str()
                        .map_or_else(|| item.to_string(), ToString::to_string);
                    let _ = write!(
                        out,
                        "<span class=\"pill mono\">{}</span>",
                        format_redacted_html(&txt)
                    );
                }
                out.push_str("</div>");
                return out;
            }
            let mut out = String::from("<div class=\"sv-list\">");
            for item in arr.iter().take(100) {
                if let serde_json::Value::Object(map) = item {
                    out.push_str(&render_object_item_html(map, depth));
                } else {
                    let _ = write!(
                        out,
                        "<div class=\"sv-item\">{}</div>",
                        render_structured_value(item, depth + 1)
                    );
                }
            }
            if arr.len() > 100 {
                let _ = write!(
                    out,
                    "<span class=\"muted\" style=\"font-size:11px;\">… and {} more item(s)</span>",
                    arr.len() - 100
                );
            }
            out.push_str("</div>");
            out
        }
        serde_json::Value::Object(map) => {
            use std::fmt::Write as _;
            if map.is_empty() {
                return "<span class=\"muted\">—</span>".to_string();
            }
            if map.values().all(serde_json::Value::is_object) {
                let mut out = String::from("<div class=\"sv-list\">");
                for (k, v) in map {
                    let body = if k == "vlan_priorities"
                        && let serde_json::Value::Object(prio_map) = v
                    {
                        render_stp_vlan_priorities_html(prio_map)
                    } else if let serde_json::Value::Object(inner) = v {
                        let mut filtered = inner.clone();
                        if filtered
                            .get("name")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|n| n == k)
                        {
                            filtered.remove("name");
                        }
                        render_structured_value(&serde_json::Value::Object(filtered), depth + 1)
                    } else {
                        render_structured_value(v, depth + 1)
                    };
                    let _ = write!(
                        out,
                        "<div class=\"sv-subcard\"><div class=\"sv-subcard-head\"><strong class=\"mono\">{}</strong></div>{body}</div>",
                        escape_html(k)
                    );
                }
                out.push_str("</div>");
                return out;
            }
            let mut out = String::from("<div class=\"sv-kv\">");
            for (k, v) in map {
                let is_empty_col = match v {
                    serde_json::Value::Null => true,
                    serde_json::Value::Array(a) => a.is_empty(),
                    serde_json::Value::Object(m) => m.is_empty(),
                    _ => false,
                };
                if !is_empty_col {
                    push_kv_row(&mut out, k, &render_named_structured_value(k, v, depth + 1));
                }
            }
            out.push_str("</div>");
            out
        }
    }
}

fn render_json_or_text_details(raw: &str, raw_label: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "<div class=\"muted\" style=\"font-size:12px;\">No additional details.</div>"
            .to_string();
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        let structured = render_structured_value(&parsed, 0);
        let bounded = json_pretty_bounded(&parsed, trimmed, MAX_SSR_JSON_PREVIEW_BYTES);
        return format!(
            "<div class=\"sv-root\">{structured}</div>{}",
            raw_json_details_html(raw_label, &bounded)
        );
    }
    let bounded_json = json_pretty_bounded(
        &serde_json::json!({ "details": trimmed }),
        "{}",
        MAX_SSR_JSON_PREVIEW_BYTES,
    );
    format!(
        "<div class=\"sv-root\"><div class=\"mono\" style=\"font-size:12px;white-space:pre-wrap;\">{}</div></div>{}",
        format_redacted_html(trimmed),
        raw_json_details_html(raw_label, &bounded_json)
    )
}

fn finding_block(
    title: &'static str,
    count: usize,
    empty_msg: &'static str,
    val: &serde_json::Value,
    raw_slug: &'static str,
    mb: bool,
) -> impl IntoView + use<> {
    let ok_s = if mb { "margin-bottom:14px;" } else { "" };
    let body_html = if count == 0 {
        String::new()
    } else {
        format!(
            "<div class=\"sv-root\"{}>{}{}</div>",
            if mb {
                " style=\"margin-bottom:14px;\""
            } else {
                ""
            },
            render_structured_value(val, 0),
            raw_json_details_html(raw_slug, &json_pretty(val, "[]")),
        )
    };
    view! {
        <h4 class="muted" style="font-size:11.5px;text-transform:uppercase;margin:0 0 8px 0;">{title}</h4>
        {if count == 0 {
            view! { <div class="empty-ok" style=ok_s>{empty_msg}</div> }.into_any()
        } else {
            view! { <div inner_html=body_html></div> }.into_any()
        }}
    }
}

/// Safely escapes JSON for embedding inside `<script type="application/json">`.
fn safe_script_json<T: serde::Serialize>(val: &T) -> String {
    escape_script_raw(&serde_json::to_string(val).unwrap_or_else(|_| "null".to_string()))
}

/// Escapes raw JSON string for safe embedding in `<script type="application/json">`.
fn escape_script_raw(raw: &str) -> String {
    raw.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

fn verdict_pill_class(verdict: &str) -> &'static str {
    match verdict.to_ascii_lowercase().as_str() {
        "unverifiable" | "down" | "deny" | "dropped" | "incompatible" | "no_route" => {
            "pill pill-err"
        }
        "conditional" | "degraded" | "blocked" | "half_open" => "pill pill-warn",
        "proven" | "up" | "permit" | "accepted" | "unique_match" | "compatible" => "pill pill-ok",
        _ => "pill",
    }
}

/// Renders the complete Leptos SSR HTML document for `hier_config` Studio.
pub fn render_studio_html(data: StudioPageData) -> String {
    let body = StudioApp(StudioAppProps { data }).to_html();
    format!("<!doctype html><html lang=\"en\" data-theme=\"dark\">{body}</html>")
}

#[component]
#[allow(clippy::too_many_lines)]
fn StudioApp(data: StudioPageData) -> impl IntoView {
    let can_mutate = !data.read_only && data.principal.capability.allows(Capability::Mutate);
    let active_id = data
        .active_snapshot
        .as_ref()
        .map_or_else(String::new, |s| s.id.clone());
    let active_tab = data.query.active_tab().to_string();

    let hydration_pill = data.active_snapshot.as_ref().map_or_else(
        || "No snapshot loaded".to_string(),
        |s| {
            format!(
                "Hydrated: {} / {} devices • {} ms",
                format_count(s.stats.hydrated_devices),
                format_count(s.stats.total_devices),
                s.load_duration_ms
            )
        },
    );
    let total_devices = data
        .active_snapshot
        .as_ref()
        .map_or(0, |s| s.stats.total_devices.max(s.devices.len()));
    let is_large_fleet = total_devices > LARGE_FLEET_UI_THRESHOLD;

    let tab_href = |tab: &str| -> String {
        let mut q = data.query.clone();
        q.tab = Some(tab.to_string());
        if !active_id.is_empty() {
            q.snapshot = Some(active_id.clone());
        }
        format!("/?{}", q.to_query_string())
    };

    let catalog_for_modal = data.catalog.clone();
    let catalog_count = data.catalog.len();
    let banner = data.banner.clone();
    let read_only = data.read_only;
    let diag_enabled = data.diag_enabled;
    let diag_count = data.diag_count;
    let diag_log_path = data.diag_log_path.clone();

    let script_payloads: [(&'static str, String); 6] = [
        (
            "studio-meta-data",
            safe_script_json(&serde_json::json!({
                "snapshot": active_id,
                "tab": active_tab,
                "lens": data.query.active_lens(),
                "groupBy": data.query.active_group_by(),
                "layout": data.query.active_layout(),
                "includeMgmt": data.query.include_mgmt.unwrap_or(false),
                "nodeRegex": data.query.node_regex.as_deref().unwrap_or(""),
                "cohortRegex": data.query.cohort_regex.as_deref().unwrap_or(""),
                "expandCohort": data.query.expand_cohort.as_deref().unwrap_or(""),
                "expandAll": data.query.expand_all.unwrap_or(false),
                "domain": data.query.active_domain(),
                "readOnly": data.read_only,
                "totalDevices": total_devices,
                "largeFleet": is_large_fleet,
                "diagEnabled": diag_enabled,
                "diagCount": diag_count,
                "diagLogPath": diag_log_path,
            })),
        ),
        (
            "studio-graph-data",
            data.graph
                .as_ref()
                .map_or_else(|| "null".to_string(), safe_script_json),
        ),
        ("studio-catalog-data", safe_script_json(&data.catalog)),
        (
            "studio-trace-data",
            data.trace_summary
                .as_deref()
                .map_or_else(|| "null".to_string(), escape_script_raw),
        ),
        (
            "studio-device-model-data",
            data.device_model
                .as_ref()
                .map_or_else(|| "null".to_string(), safe_script_json),
        ),
        ("studio-assertions-data", safe_script_json(&data.assertions)),
    ];

    view! {
        <head>
            <meta charset="utf-8"/>
            <meta name="viewport" content="width=device-width, initial-scale=1"/>
            <title>"hier_config Studio"</title>
            <style>{STUDIO_CSS}</style>
        </head>
        <body>
            <header class="studio-header">
                <div class="header-left">
                    <a class="brand" href="/">
                        <span class="brand-mark">"hc"</span>
                        <span>"hier_config Studio"</span>
                    </a>

                    <form method="get" action="/" style="display:flex;gap:6px;align-items:center;">
                        <input type="hidden" name="tab" value=active_tab.clone()/>
                        <select name="snapshot" aria-label="Active Snapshot" style="max-width:260px;">
                            <option value="">"-- Loaded Snapshots --"</option>
                            {data.snapshots.iter().map(|s| {
                                let id = s.id.clone();
                                let selected = id == active_id;
                                let dev_count = s.stats.total_devices.max(s.devices.len());
                                let label = format!("{id} ({dev_count} devs)");
                                view! { <option value=id selected=selected>{label}</option> }
                            }).collect_view()}
                        </select>
                        <button type="submit" class="btn-ghost btn-sm">"Switch"</button>
                    </form>

                    <button type="button" id="studio-dataset-trigger" class="btn-ghost btn-sm" data-testid="dataset-switcher-btn">
                        {format!("⊞ Datasets ({catalog_count})")}
                    </button>

                    <button type="button" id="studio-cmd-trigger" class="btn-ghost btn-sm" data-testid="command-palette-btn">
                        <span>"⌕ Search"</span>
                        <span class="kbd">"⌘K"</span>
                    </button>
                </div>

                <div class="header-right">
                    <span class="pill mono" data-testid="lazy-stats-pill">{hydration_pill}</span>
                    {if diag_enabled {
                        Some(view! {
                            <button type="button" id="studio-diag-trigger" class="pill pill-warn mono" style="cursor:pointer;" data-testid="diag-status-pill">
                                {format!("Diag ({diag_count})")}
                            </button>
                        })
                    } else {
                        None
                    }}
                    {if data.read_only {
                        Some(view! { <span class="pill pill-ro" data-testid="read-only-badge">"READ-ONLY"</span> })
                    } else {
                        None
                    }}
                    <button type="button" id="studio-theme-toggle" class="btn-ghost btn-sm" data-testid="theme-toggle">"☀ Light"</button>
                    <a class="pill" href="/api/v1/openapi.json">"OpenAPI 3.1"</a>
                </div>
            </header>

            <nav class="studio-nav">
                <div class="nav-tabs">
                    {[
                        ("topology", "◎ Topology Canvas & What-If", None),
                        ("explorer", "▤ 3-Pane Provenance Explorer", None),
                        ("workbench", "⚡ Question Workbench", None),
                        ("assertions", "✓ Assertions", Some("nav-assertions-tab")),
                        ("health", "⛨ Fleet Health", None),
                    ].into_iter().map(|(slug, label, tid)| {
                        let cls = if active_tab == slug { "active" } else { "" };
                        view! { <a href=tab_href(slug) class=cls data-testid=tid>{label}</a> }
                    }).collect_view()}
                </div>
                {data.active_snapshot.as_ref().map(|s| view! {
                    <div class="muted mono" style="font-size:11.5px;white-space:nowrap;">
                        {format!("{} · {} devices · {} hosts", s.id, s.devices.len(), s.host_count)}
                    </div>
                })}
            </nav>

            <main class="studio-main">
                {banner.map(|msg| view! { <div class="banner"><span>"⚠"</span><span>{msg}</span></div> })}
                {match active_tab.as_str() {
                    "explorer" => render_explorer_section(&data).into_any(),
                    "workbench" => render_workbench_section(&data).into_any(),
                    "assertions" => render_assertions_section(&data).into_any(),
                    "health" => render_health_section(&data).into_any(),
                    _ => render_topology_section(&data, can_mutate).into_any(),
                }}
            </main>

            // Slide-over Device & Relationship Inspector Drawer
            <aside class="inspector-drawer" id="studio-inspector" data-testid="inspector-drawer" aria-label="Inspector Drawer">
                <div class="panel-resize-handle panel-resize-x" data-testid="inspector-resize-handle" data-resize-key="inspector_w" data-resize-target="studio-inspector" data-resize-axis="x-left" data-resize-min="320" data-resize-max="920" data-resize-default="420" title="Drag to resize · Double-click to reset"></div>
                <div class="drawer-header">
                    <div>
                        <h3 id="inspector-title" style="margin:0 0 6px 0;font-size:15px;">"Inspector"</h3>
                        <div id="inspector-sub" style="display:flex;flex-wrap:wrap;gap:5px;"></div>
                    </div>
                    <button type="button" id="inspector-close" class="btn-ghost btn-sm" aria-label="Close Inspector">"✕"</button>
                </div>
                <div class="drawer-body" id="inspector-body">
                    <p class="muted">"Click any device node or relationship edge on the canvas to inspect its protocol state, peers, and provenance."</p>
                </div>
            </aside>

            {if diag_enabled {
                let path_display = diag_log_path.unwrap_or_else(|| "in-memory ring buffer".to_string());
                Some(view! {
                    <aside class="inspector-drawer" id="studio-diag-drawer" data-testid="diag-drawer" aria-label="Diagnostics Drawer">
                        <div class="panel-resize-handle panel-resize-x" data-testid="diag-resize-handle" data-resize-key="diag_w" data-resize-target="studio-diag-drawer" data-resize-axis="x-left" data-resize-min="320" data-resize-max="920" data-resize-default="420" title="Drag to resize · Double-click to reset"></div>
                        <div class="drawer-header">
                            <div>
                                <h3 style="margin:0 0 6px 0;font-size:15px;">"Diagnostics Capture"</h3>
                                <div class="muted mono" id="diag-log-path" style="font-size:11px;word-break:break-all;">{path_display}</div>
                            </div>
                            <button type="button" id="diag-close" class="btn-ghost btn-sm" aria-label="Close Diagnostics">"✕"</button>
                        </div>
                        <div class="drawer-body">
                            <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;">
                                <button type="button" id="diag-copy-prompt-btn" class="btn btn-sm" data-testid="diag-copy-prompt-btn">"Copy Agent Prompt"</button>
                                <button type="button" id="diag-refresh-btn" class="btn-ghost btn-sm">"Refresh"</button>
                                <button type="button" id="diag-clear-btn" class="btn-ghost btn-sm">"Clear"</button>
                            </div>
                            <div id="diag-copy-status" class="muted" style="font-size:11.5px;margin-bottom:10px;"></div>
                            <div id="diag-drawer-body">
                                <p class="muted">"Loading diagnostics bundle..."</p>
                            </div>
                        </div>
                    </aside>
                })
            } else {
                None
            }}

            // Global Command Palette Modal (⌘K / /)
            <div class="modal-backdrop" id="studio-cmd-modal" data-testid="command-palette">
                <div class="modal-panel" role="dialog" aria-label="Quick Search">
                    <div class="modal-search">
                        <span class="muted">"⌕"</span>
                        <input type="text" id="studio-cmd-input" placeholder="Jump to device, IP, VRF, link, dataset, or question..."/>
                        <span class="kbd">"ESC"</span>
                    </div>
                    <div class="modal-list" id="studio-cmd-list"></div>
                </div>
            </div>

            // Wide Full Neutral Model Explorer Modal (opened from Topology Device Inspector)
            <div class="modal-backdrop" id="studio-model-modal" data-testid="neutral-model-modal">
                <div class="modal-panel nm-wide-modal" role="dialog" aria-label="Full Neutral Model Explorer">
                    <div class="drawer-header">
                        <div>
                            <h3 id="model-modal-title" style="margin:0 0 4px 0;font-size:16px;">"Neutral Model Explorer"</h3>
                            <div id="model-modal-sub" style="display:flex;flex-wrap:wrap;gap:6px;"></div>
                        </div>
                        <button type="button" id="model-modal-close" class="btn-ghost btn-sm" aria-label="Close Neutral Model Modal">"✕"</button>
                    </div>
                    <div id="model-modal-body" class="drawer-body"></div>
                </div>
            </div>

            // Unified Click-to-Dive-Deeper Drill-Down Modal with Breadcrumb History
            <div class="modal-backdrop" id="studio-drill-modal" data-testid="drilldown-modal">
                <div class="modal-panel nm-wide-modal" role="dialog" aria-label="Entity Detail Drill-Down">
                    <div class="drawer-header">
                        <div style="min-width:0;flex:1;">
                            <div id="drill-breadcrumbs" class="drill-breadcrumbs" data-testid="drilldown-breadcrumbs"></div>
                            <h3 id="drill-title" style="margin:0 0 4px 0;font-size:16px;">"Entity Detail"</h3>
                            <div id="drill-sub" style="display:flex;flex-wrap:wrap;gap:6px;"></div>
                        </div>
                        <div style="display:flex;gap:6px;align-items:center;">
                            <button type="button" id="drill-back" class="btn-ghost btn-sm" style="display:none;" aria-label="Back in drill-down history">"← Back"</button>
                            <button type="button" id="drill-close" class="btn-ghost btn-sm" aria-label="Close Detail Drill-Down">"✕"</button>
                        </div>
                    </div>
                    <div id="drill-body" class="drawer-body"></div>
                </div>
            </div>

            // Dataset Switcher Modal
            {render_dataset_modal(&catalog_for_modal, &active_tab, read_only)}

            // Embedded zero-round-trip JSON payloads + self-contained interactive JS engine
            {script_payloads.into_iter().map(|(id, json)| view! {
                <script type="application/json" id=id inner_html=json></script>
            }).collect_view()}
            <script inner_html=STUDIO_JS></script>
        </body>
    }
}

fn render_dataset_modal(
    catalog: &[DatasetCatalogEntry],
    active_tab: &str,
    read_only: bool,
) -> impl IntoView + use<> {
    let tab = active_tab.to_string();
    let items = catalog.to_vec();
    view! {
        <div class="modal-backdrop" id="studio-dataset-modal" data-testid="dataset-modal">
            <div class="modal-panel" style="width:min(920px,96vw);" role="dialog" aria-label="Dataset Switcher">
                <div class="modal-search">
                    <span class="muted">"⊞"</span>
                    <input type="text" id="studio-dataset-search" placeholder="Filter examples & native JSON scenarios..."/>
                    <div style="display:flex;gap:4px;">
                        {[("all", "All"), ("example_dir", "Examples"), ("declarative_scenario", "Scenarios"), ("loaded", "Loaded")].into_iter().map(|(slug, label)| {
                            let cls = if slug == "all" { "lens-pill active" } else { "lens-pill" };
                            view! { <button type="button" class=cls data-ds-filter=slug>{label}</button> }
                        }).collect_view()}
                    </div>
                    <button type="button" id="studio-dataset-close" class="btn-ghost btn-sm">"✕"</button>
                </div>
                <div class="dir-loader-bar" data-testid="load-directory-form">
                    {if read_only {
                        view! {
                            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;">
                                <span class="muted" style="font-size:12px;">"Load Local Config Directory is disabled in --read-only mode."</span>
                                <span class="pill pill-ro">"READ-ONLY"</span>
                            </div>
                        }.into_any()
                    } else {
                        view! {
                            <form id="studio-load-dir-form" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;width:100%;">
                                <span class="muted" style="font-size:11.5px;font-weight:600;white-space:nowrap;">"Load Local Config Directory:"</span>
                                <input type="text" id="studio-load-dir-path" name="path" placeholder="/path/to/network/configs" style="flex:1;min-width:220px;" required/>
                                <input type="text" id="studio-load-dir-name" name="name" placeholder="Optional snapshot name" style="width:180px;"/>
                                <button type="submit" class="btn-sm" id="studio-load-dir-btn">"Load Directory"</button>
                                <span id="studio-load-dir-status" class="muted" style="font-size:11.5px;"></span>
                            </form>
                        }.into_any()
                    }}
                </div>
                <div class="dataset-grid">
                    {items.into_iter().map(|entry| {
                        let (kind_slug, kind_label) = match entry.kind {
                            DatasetKind::ExampleDir => ("example_dir", "Example"),
                            DatasetKind::DeclarativeScenario => ("declarative_scenario", "Scenario"),
                            DatasetKind::SnapshotDir => ("snapshot_dir", "Snapshot"),
                        };
                        let search_blob = format!(
                            "{} {} {}",
                            entry.id,
                            entry.name,
                            entry.description.as_deref().unwrap_or("")
                        );
                        let desc = entry.description.unwrap_or_else(|| "Multi-vendor network topology & verification dataset".to_string());
                        let loaded_str = if entry.loaded { "true" } else { "false" };
                        let tab_val = tab.clone();
                        view! {
                            <div class="dataset-card" data-ds-search=search_blob data-ds-kind=kind_slug data-ds-loaded=loaded_str>
                                <div>
                                    <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:4px;">
                                        <strong class="mono" style="font-size:12px;word-break:break-all;">{entry.id.clone()}</strong>
                                        <span class=if entry.loaded { "pill pill-ok" } else { "pill" }>
                                            {if entry.loaded { "Loaded" } else { kind_label }}
                                        </span>
                                    </div>
                                    <div class="muted" style="font-size:11.5px;margin-bottom:8px;">{desc}</div>
                                </div>
                                <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
                                    <span class="muted mono" style="font-size:11px;">
                                        {format!("{} devs · {} presets", entry.device_count, entry.preset_count)}
                                    </span>
                                    <form method="post" action="/ui/load-dataset" style="margin:0;">
                                        <input type="hidden" name="dataset_id" value=entry.id/>
                                        <input type="hidden" name="tab" value=tab_val/>
                                        <button type="submit" class="btn-sm">"Load"</button>
                                    </form>
                                </div>
                            </div>
                        }
                    }).collect_view()}
                </div>
            </div>
        </div>
    }
}

#[allow(clippy::too_many_lines)]
fn render_topology_section(data: &StudioPageData, can_mutate: bool) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return view! {
            <div class="card" style="text-align:center;padding:42px 20px;">
                <h2 style="font-size:18px;margin-bottom:8px;">"Welcome to hier_config Studio"</h2>
                <p class="muted" style="max-width:560px;margin:0 auto 16px;">
                    "Open the Dataset Switcher above to load any multi-vendor example or declarative JSON scenario and explore its interactive 6-lens topology, provenance, and what-if impact."
                </p>
            </div>
        }
        .into_any();
    };

    let snap_id = snap.id.clone();
    let active_lens = data.query.active_lens().to_string();
    let active_group_by = data.query.active_group_by().to_string();
    let active_layout = data.query.active_layout().to_string();
    let include_mgmt = data.query.include_mgmt.unwrap_or(false);
    let coi = data.query.coi.clone().unwrap_or_default();
    let coi_hops = data.query.coi_hops.unwrap_or(2);
    let node_regex = data.query.node_regex.clone().unwrap_or_default();
    let cohort_regex = data.query.cohort_regex.clone().unwrap_or_default();
    let expand_cohort = data
        .query
        .expand_cohort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let expand_all = data.query.expand_all.unwrap_or(false);
    let graph = data.graph.as_ref();
    let visible_nodes_count = graph.map_or(0, |g| g.nodes.len());
    let use_canvas_default = visible_nodes_count > CANVAS_RENDER_NODE_THRESHOLD;
    let svg_markup = if use_canvas_default {
        String::new()
    } else {
        graph.map_or_else(String::new, VisualGraph::to_svg)
    };
    let edges = graph.map_or_else(Vec::new, |g| g.edges.clone());
    let hidden_mgmt_edges = graph.map_or(0, |g| g.stats.hidden_mgmt_edges);
    let visible_mgmt_edges = edges
        .iter()
        .filter(|e| e.metadata.get("plane").map(String::as_str) == Some("mgmt"))
        .count();
    let mgmt_count = if include_mgmt {
        visible_mgmt_edges
    } else {
        hidden_mgmt_edges
    };
    let mut proto_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for edge in &edges {
        *proto_counts.entry(edge.protocol.clone()).or_default() += 1;
    }
    let edges_empty = edges.is_empty();
    let stats_line = graph.map_or_else(String::new, |g| {
        format!(
            "{} visible nodes · {} edges · {} cohorts · {} snowflakes",
            g.stats.visible_nodes,
            g.stats.visible_edges,
            g.stats.folded_cohorts,
            g.stats.snowflake_count
        )
    });
    let current_page = data.query.page.unwrap_or(1).max(1);
    let (paged_devices, total_matched_devices, device_pages) =
        paginate_devices(&snap.devices, data.query.device_q.as_deref(), current_page);
    let auto_folded = graph.is_some_and(|g| g.auto_folded);
    let total_snap_devices = snap.stats.total_devices.max(snap.devices.len());
    let total_edges = edges.len();
    let edge_pages = total_edges.div_ceil(UI_PAGE_SIZE).max(1);
    let edge_start = (current_page.min(edge_pages) - 1) * UI_PAGE_SIZE;
    let stage_result = data.stage_result.clone();
    let effective_fold = data.query.fold.unwrap_or(auto_folded);
    let has_focus = data.query.has_focus();
    let reset_topo_href = data
        .query
        .topology_href(&snap_id, &active_lens, false, false);
    let mut mgmt_q = data.query.clone();
    mgmt_q.include_mgmt = Some(!include_mgmt);
    let mgmt_toggle_href = mgmt_q.topology_href(&snap_id, &active_lens, effective_fold, true);
    let mut show_all_q = data.query.clone();
    show_all_q.expand_all = Some(true);
    show_all_q.fold = Some(false);
    let show_all_href = show_all_q.topology_href(&snap_id, &active_lens, false, true);
    let snap_enc = url_encode(&snap_id);
    let mut api_graph_prefix = format!(
        "/api/v1/snapshots/{snap_enc}/graph?lens={active_lens}&group_by={active_group_by}&layout={active_layout}&include_mgmt={include_mgmt}&fold={effective_fold}"
    );
    if !node_regex.trim().is_empty() {
        api_graph_prefix.push_str("&node_regex=");
        api_graph_prefix.push_str(&url_encode(node_regex.trim()));
    }
    if !cohort_regex.trim().is_empty() {
        api_graph_prefix.push_str("&cohort_regex=");
        api_graph_prefix.push_str(&url_encode(cohort_regex.trim()));
    }
    if let Some(ec) = &expand_cohort {
        api_graph_prefix.push_str("&expand_cohort=");
        api_graph_prefix.push_str(&url_encode(ec));
    }
    if expand_all {
        api_graph_prefix.push_str("&expand_all=true");
    }
    api_graph_prefix.push_str("&format=");

    let projection_form_view = view! {
        <form id="topo-projection-form" data-testid="topology-projection-form" method="get" action="/" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px;">
            <input type="hidden" name="snapshot" value=snap_id.clone()/>
            <input type="hidden" name="tab" value="topology"/>
            <input type="hidden" name="lens" value=active_lens.clone()/>
            <input type="hidden" name="include_mgmt" value=include_mgmt.to_string()/>
            {expand_cohort.as_ref().map(|ec| view! {
                <input type="hidden" name="expand_cohort" value=ec.clone()/>
            })}
            <select name="group_by" aria-label="Group By" data-testid="group-by-select" data-auto-submit="true" title="Group swimlanes or affinity clusters by">
                {GroupBy::ALL.iter().map(|gb| {
                    let slug = gb.as_str();
                    let lbl = format!("Group: {}", gb.label());
                    view! { <option value=slug selected=slug == active_group_by>{lbl}</option> }
                }).collect_view()}
            </select>
            <select name="layout" aria-label="Layout Mode" data-testid="layout-mode-select" data-auto-submit="true" title="Spatial layout engine (Organic Force auto-engages above 30 nodes)">
                <option value="auto" selected=active_layout == "auto">"Layout: Auto (Organic > 30)"</option>
                {LayoutMode::ALL.iter().map(|lm| {
                    let slug = lm.as_str();
                    let lbl = format!("Layout: {}", lm.label());
                    view! { <option value=slug selected=slug == active_layout>{lbl}</option> }
                }).collect_view()}
            </select>
            <input type="text" name="node_regex" id="topo-node-regex" data-testid="node-regex-input" value=node_regex placeholder="Filter regex (e.g. ^ar-)" title="Filter devices by regex (renders all matched devices together on canvas)" style="width:175px;"/>
            <input type="text" name="cohort_regex" id="topo-cohort-regex" data-testid="cohort-regex-input" value=cohort_regex placeholder="Cohort regex (e.g. ^([^-]+)-)" title="Group devices into custom cohorts using capture group 1" style="width:195px;"/>
            <button type="button" id="save-cohort-btn" data-testid="save-cohort-btn" class="btn-ghost btn-sm" title="Save current regex filter/cohort preset to browser storage">"+ Save Cohort"</button>
            <label class="pill" style="cursor:pointer;" title="Show all devices on the hardware-accelerated canvas without auto-folding">
                <input type="checkbox" name="expand_all" value="true" checked=expand_all data-testid="expand-all-toggle" data-auto-submit="true" style="margin:0;"/>
                "Show All Devices"
            </label>
            <label class="pill" style="cursor:pointer;">
                <input type="checkbox" name="fold" value="true" checked=effective_fold data-auto-submit="true" style="margin:0;"/>
                "Symmetry Folding (×N)"
            </label>
            <input type="text" name="coi" list="topo-nodes" value=coi placeholder="CoI root device..." style="width:165px;"/>
            <datalist id="topo-nodes">
                {paged_devices.iter().map(|d| view! { <option value=d.clone()/> }).collect_view()}
            </datalist>
            <select name="coi_hops" aria-label="CoI Hops">
                {(1_usize..=3).map(|h| {
                    let lbl = if h == 1 { "1 hop".to_string() } else { format!("{h} hops") };
                    view! { <option value=h.to_string() selected=coi_hops == h>{lbl}</option> }
                }).collect_view()}
            </select>
            <button type="submit" class="btn-sm">"Apply Projection"</button>
            {if has_focus {
                Some(view! { <a class="btn btn-ghost btn-sm" data-testid="clear-focus-btn" href=reset_topo_href.clone()>"Clear Focus"</a> })
            } else {
                None
            }}
        </form>
        <div id="saved-cohorts-bar" data-testid="saved-cohorts-bar" class="saved-cohorts-bar" style="display:none;"></div>
    }
    .into_any();

    let canvas_stage_view = view! {
        <div class="canvas-stage" id="viz-stage" data-render-mode=if use_canvas_default { "canvas" } else { "svg" } data-node-count=visible_nodes_count.to_string()>
            <div class="canvas-toolbar" data-testid="canvas-toolbar">
                <button type="button" id="viz-renderer-toggle" class="btn-ghost btn-sm" data-testid="renderer-toggle" title="Switch between interactive SVG and hardware-accelerated HTML5 Canvas 2D renderer">
                    {if use_canvas_default { "Canvas (60fps)" } else { "SVG / Canvas" }}
                </button>
                <button type="button" id="viz-density-toggle" class="btn-ghost btn-sm" data-testid="density-toggle" title="Toggle Compact / Detailed Node & Interface Labels">"Detailed"</button>
                <button type="button" id="viz-labels-toggle" class="btn-ghost btn-sm" data-testid="labels-toggle" title="Toggle Semantic-Zoom Auto / All Edge Labels">"Labels: Auto"</button>
                <label class="pill" style="gap:4px;padding:2px 8px;font-size:11px;" title="Highway cubic-Bézier edge bundle tightness (β)">
                    "β"
                    <input type="range" id="viz-bundle-beta" data-testid="bundle-beta-slider" min="0" max="0.92" step="0.02" value="0.78" style="width:58px;margin:0;accent-color:var(--accent);"/>
                </label>
                <button type="button" id="viz-physics-toggle" class="btn-ghost btn-sm" data-testid="physics-pin-toggle" title="Toggle live drag physics relaxation vs. pinned/frozen positions">"Physics: Live"</button>
                <button type="button" id="viz-leaf-fans-toggle" class="btn-ghost btn-sm" data-testid="condense-leaf-fans-toggle" title="Collapse groups of ≥ 6 degree-1/2 access switches sharing the same upstream distribution hub into a compact satellite badge">"Condense Leaf Fans"</button>
                <button type="button" id="viz-zoom-out" class="btn-ghost btn-sm" title="Zoom Out (-)">"−"</button>
                <span id="viz-zoom-pct" class="mono muted" style="font-size:11.5px;min-width:40px;text-align:center;">"100%"</span>
                <button type="button" id="viz-zoom-in" class="btn-ghost btn-sm" title="Zoom In (+)">"+"</button>
                <button type="button" id="viz-fit" class="btn-ghost btn-sm" title="Fit to View (0)">"Fit"</button>
                <button type="button" id="viz-reset" class="btn-ghost btn-sm" title="Reset Selection (Esc)">"Reset"</button>
            </div>
            <div id="viz-svg-host" inner_html=svg_markup style=if use_canvas_default { "width:100%;height:100%;display:none;" } else { "width:100%;height:100%;" }></div>
            <canvas id="viz-canvas" class="viz-canvas" data-testid="viz-canvas" style=if use_canvas_default { "display:block;" } else { "display:none;" }></canvas>
            <div class="canvas-legend">
                {[("#38bdf8", "BGP"), ("#34d399", "OSPF"), ("#a78bfa", "IS-IS"), ("#60a5fa", "L3"), ("#f59e0b", "STP"), ("#c084fc", "VXLAN/EVPN"), ("#f87171", "Down/Problem")].into_iter().map(|(c, l)| view! {
                    <span class="legend-item"><span class="legend-swatch" style=format!("background:{c};")></span>{l}</span>
                }).collect_view()}
                {[("dot dot-ok", "Proven"), ("dot dot-warn", "Conditional"), ("dot dot-err", "Unverifiable")].into_iter().map(|(c, l)| view! {
                    <span class="legend-item"><span class=c></span>{l}</span>
                }).collect_view()}
            </div>
            <div class="canvas-hint">"Two-finger scroll / drag: pan · Pinch / +/-: zoom · Click: inspect · ⌘K: search"</div>
            <div class="panel-resize-handle panel-resize-y" data-testid="canvas-resize-handle" data-resize-key="canvas_h" data-resize-target="viz-stage" data-resize-axis="y-bottom" data-resize-min="340" data-resize-max="1200" data-resize-default="560" title="Drag to resize canvas height · Double-click to reset"></div>
        </div>
    }
    .into_any();

    view! {
        <div class="topology-shell">
            <div class="card" style="padding:14px;">
                <div class="card-header" style="margin-bottom:10px;">
                    <div class="lens-bar" data-testid="topology-lens-bar">
                        {Lens::ALL.iter().map(|lens| {
                            let href = data.query.topology_href(&snap_id, lens.as_str(), effective_fold, true);
                            let cls = if lens.as_str() == active_lens { "lens-pill active" } else { "lens-pill" };
                            view! { <a href=href class=cls data-lens-pill=lens.as_str()>{lens.label()}</a> }
                        }).collect_view()}
                    </div>
                    <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                        <span class="pill mono" id="viz-stats-pill">{stats_line}</span>
                        {[("mermaid", "Mermaid"), ("dot", "DOT"), ("svg", "SVG")].into_iter().map(|(fmt, lbl)| {
                            view! { <a class="pill" href=format!("{api_graph_prefix}{fmt}")>{lbl}</a> }
                        }).collect_view()}
                    </div>
                </div>

                {projection_form_view}

                {if proto_counts.is_empty() && mgmt_count == 0 {
                    if edges_empty {
                        Some(view! {
                            <div class="proto-filter-bar">
                                <span class="pill pill-warn">"No edges in this semantic lens — try L3 / BGP & IGP or L1 / Interfaces"</span>
                            </div>
                        }.into_any())
                    } else {
                        None
                    }
                } else {
                    let mgmt_cls = if include_mgmt { "proto-chip" } else { "proto-chip is-off" };
                    let mgmt_lbl = format!("Mgmt / OOB ({mgmt_count})");
                    Some(view! {
                        <div class="proto-filter-bar" data-testid="protocol-filter-bar">
                            <span class="muted" style="font-size:11px;font-weight:600;">"Layers:"</span>
                            {proto_counts.into_iter().map(|(proto, count)| {
                                let label = format!("{} ({count})", proto.to_ascii_uppercase());
                                view! {
                                    <button type="button" class="proto-chip" data-proto-toggle=proto>{label}</button>
                                }
                            }).collect_view()}
                            <a href=mgmt_toggle_href class=mgmt_cls data-testid="mgmt-filter-chip" title="Toggle Management / Out-of-Band plane links & pure-OOB devices">{mgmt_lbl}</a>
                        </div>
                    }.into_any())
                }}

                {if auto_folded {
                    Some(view! {
                        <div class="epistemic-banner" data-testid="large-fleet-banner" style="margin-bottom:10px;">
                            <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">
                                <div>
                                    <strong style="font-size:13px;">"Showing folded fleet cohorts — click any cohort or press ⌘K to focus a device"</strong>
                                    <div class="muted" style="font-size:12px;margin-top:2px;">
                                        {format!(
                                            "{} devices auto-folded into {} compact cohort cards for instant canvas rendering.",
                                            format_count(total_snap_devices),
                                            format_count(visible_nodes_count)
                                        )}
                                    </div>
                                </div>
                                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                                    <a class="btn btn-ghost btn-sm" data-testid="show-all-devices-btn" href=show_all_href>"Show All Devices"</a>
                                    <span class="pill pill-accent mono">{format!("Auto-Folded · {} devs", format_count(total_snap_devices))}</span>
                                </div>
                            </div>
                        </div>
                    })
                } else {
                    None
                }}

                {if active_lens == "epistemic_trust" {
                    let (proven_n, cond_n, unv_n) = data.graph.as_ref().map_or((0, 0, 0), |g| {
                        g.nodes.iter().fold((0_usize, 0_usize, 0_usize), |(p, c, u), n| {
                            match n.epistemic_verdict.as_str() {
                                "unverifiable" => (p, c, u + 1),
                                "conditional" => (p, c + 1, u),
                                _ => (p + 1, c, u),
                            }
                        })
                    });
                    Some(view! {
                        <div class="epistemic-banner" data-testid="epistemic-trust-banner">
                            <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap;">
                                <div style="max-width:780px;">
                                    <div style="font-weight:650;font-size:13px;margin-bottom:4px;">"What is Epistemic Trust?"</div>
                                    <div class="muted" style="font-size:12px;line-height:1.5;">
                                        "Shows how completely each device's forwarding & control-plane config is modeled in NeutralConfig vs. unmodeled ResidualConfig — "
                                        <strong style="color:var(--ok);">"Proven"</strong>" (emerald: 0 unmodeled forwarding lines), "
                                        <strong style="color:var(--warn);">"Conditional"</strong>" (amber: partial residuals), "
                                        <strong style="color:var(--err);">"Unverifiable"</strong>" (rose: critical unmodeled lines) — and distinguishes explicit L1 physical links (solid emerald) vs. inferred L3/VLAN links (dashed sky-blue)."
                                    </div>
                                </div>
                                <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                                    <span class="pill pill-ok">{format!("Proven: {proven_n}")}</span>
                                    <span class="pill pill-warn">{format!("Conditional: {cond_n}")}</span>
                                    <span class="pill pill-err">{format!("Unverifiable: {unv_n}")}</span>
                                    <span class="pill"><span class="legend-swatch" style="background:#22c55e;"></span>"Explicit L1"</span>
                                    <span class="pill"><span class="legend-swatch" style="background:#38bdf8;border-bottom:2px dashed #38bdf8;height:0;"></span>"Inferred L3/VLAN"</span>
                                </div>
                            </div>
                        </div>
                    })
                } else {
                    None
                }}

                {canvas_stage_view}

                <div id="flow-timeline-host" data-testid="hop-timeline-host"></div>
            </div>

            <div class="grid-2 resizable-split-2" id="topo-bottom-split" data-split-key="topo_split_cols" data-split-default="1fr 1fr">
                <div class="card">
                    <div class="card-header">
                        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                            <h3>"Relationship Explorer & Flow Playback"</h3>
                            {
                                let problem_cnt = edges.iter().filter(|e| e.status.is_problem()).count();
                                if problem_cnt > 0 {
                                    Some(view! { <span class="pill pill-err" data-testid="problem-links-pill">{format!("⚠ {problem_cnt} problem link(s) floated first")}</span> })
                                } else {
                                    None
                                }
                            }
                        </div>
                        <input type="text" data-table-filter="rel-table" placeholder="Filter links..." style="width:170px;"/>
                    </div>
                    <form id="studio-trace-form" method="get" action="/" style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;">
                        <input type="hidden" name="snapshot" value=snap_id.clone()/>
                        <input type="hidden" name="tab" value="topology"/>
                        <input type="hidden" name="lens" value=active_lens.clone()/>
                        <select name="trace_mode" aria-label="Trace Mode">
                            <option value="trace">"Trace Flow"</option>
                            <option value="policy_path">"Policy Path"</option>
                        </select>
                        <select name="trace_src_node">
                            {paged_devices.iter().map(|d| view! { <option value=d.clone()>{d.clone()}</option> }).collect_view()}
                        </select>
                        <input type="text" name="trace_src_ip" placeholder="src IP (10.1.0.1)" style="width:130px;"/>
                        <input type="text" name="trace_dst_ip" placeholder="dst IP (198.51.100.1)" style="width:145px;"/>
                        <button type="submit" class="btn-sm">"⚡ Run"</button>
                    </form>

                    <div class="table-wrap" style="max-height:340px;">
                        <table id="rel-table" data-sortable="true">
                            <thead>
                                <tr><th>"Source"</th><th>"Target"</th><th>"Protocol"</th><th>"Status"</th><th>"Relationship"</th></tr>
                            </thead>
                            <tbody>
                                {edges.into_iter().skip(edge_start).take(UI_PAGE_SIZE).map(|e| {
                                    let is_prob = e.status.is_problem();
                                    let row_cls = if is_prob { "is-problem-row" } else { "" };
                                    let status_str = format!("{:?}", e.status).to_ascii_lowercase();
                                    let status_cls = verdict_pill_class(&status_str);
                                    let reason = e.metadata.get("problem_reason").cloned().unwrap_or_default();
                                    let detail_lbl = if reason.is_empty() {
                                        e.label
                                    } else {
                                        format!("{} — {reason}", e.label)
                                    };
                                    view! {
                                        <tr class=row_cls data-edge-row=e.id data-problem=if is_prob { "true" } else { "false" }>
                                            <td class="mono">{e.source}</td>
                                            <td class="mono">{e.target}</td>
                                            <td><span class="pill mono">{e.protocol.to_ascii_uppercase()}</span></td>
                                            <td><span class=status_cls>{status_str}</span></td>
                                            <td class="mono muted">{detail_lbl}</td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                    {if edge_pages > 1 || device_pages > 1 {
                        let prev_href = format!("{reset_topo_href}&page={}", current_page.saturating_sub(1).max(1));
                        let next_href = format!("{reset_topo_href}&page={}", (current_page + 1).min(edge_pages.max(device_pages)));
                        Some(view! {
                            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:10px;font-size:12px;" data-testid="topology-pagination">
                                <span class="muted mono">
                                    {format!(
                                        "Page {current_page} · {} devices matched · {} relationships",
                                        format_count(total_matched_devices),
                                        format_count(total_edges)
                                    )}
                                </span>
                                <div style="display:flex;gap:6px;">
                                    <a class="btn btn-ghost btn-sm" href=prev_href>"← Prev"</a>
                                    <a class="btn btn-ghost btn-sm" href=next_href>"Next →"</a>
                                </div>
                            </div>
                        })
                    } else {
                        None
                    }}
                </div>

                {if can_mutate {
                    Some(view! {
                        <div class="panel-resize-handle panel-resize-col" data-testid="topo-split-resize" data-resize-grid="topo-bottom-split" data-resize-col="0" title="Drag to resize columns · Double-click to reset"></div>
                        {render_whatif_card(&snap_id, &paged_devices, stage_result).into_any()}
                    }.into_any())
                } else {
                    None
                }}
            </div>
        </div>
    }
    .into_any()
}

fn render_whatif_card(
    snap_id: &str,
    devices: &[String],
    stage_result: Option<(StageDiffResponse, StageRemediationResponse)>,
) -> impl IntoView + use<> {
    let snap = snap_id.to_string();
    let devs = devices.to_vec();
    view! {
        <div class="card" data-testid="whatif-sandbox">
            <div class="card-header">
                <h3>"What-If Sandbox (Ephemeral StagedNetwork)"</h3>
                <span class="pill pill-purple">"In-Memory"</span>
            </div>
            <form method="post" action="/ui/stage" style="display:flex;flex-direction:column;gap:8px;">
                <input type="hidden" name="snapshot" value=snap/>
                <select name="device">
                    {devs.into_iter().map(|d| {
                        let val = d.clone();
                        view! { <option value=val>{d}</option> }
                    }).collect_view()}
                </select>
                <textarea name="cli_patch" rows="4" class="mono" placeholder="interface GigabitEthernet0/0\n  shutdown"></textarea>
                <button type="submit">"Simulate Change & Compute Remediation"</button>
            </form>
            {stage_result.map(|(diff, rem)| {
                let rem_txt = rem.devices.iter().map(|d| {
                    format!(
                        "! === {} Remediation ===\n{}\n\n! === {} Rollback ===\n{}",
                        d.device,
                        d.remediation_lines.join("\n"),
                        d.device,
                        d.rollback_lines.join("\n"),
                    )
                }).collect::<Vec<_>>().join("\n\n");
                view! {
                    <div data-testid="whatif-diff-summary">
                        <div class="diff-summary">
                            {diff_box("Changed Flows", diff.changed_flow_count, "diff-box", "font-size:20px;")}
                            {diff_box("Regressions", diff.dropped_count, "diff-box is-reg", "font-size:20px;color:var(--err);")}
                            {diff_box("New Exposures", diff.added_count, "diff-box is-exp", "font-size:20px;color:var(--ok);")}
                        </div>
                        <pre>{rem_txt}</pre>
                    </div>
                }
            })}
        </div>
    }
}

fn render_cli_line_view(idx: usize, line: &str) -> impl IntoView + use<> {
    let trimmed = line.trim_start();
    let cls = if trimmed.starts_with('!') || trimmed.starts_with('#') {
        "cli-comment"
    } else if [
        "interface ",
        "router ",
        "vrf ",
        "ip access-list",
        "route-map ",
        "set ",
    ]
    .iter()
    .any(|p| trimmed.starts_with(p))
    {
        "cli-kw"
    } else if trimmed.contains("shutdown") || trimmed.starts_with("deny ") {
        "cli-warn"
    } else {
        ""
    };
    let has_secret = line.contains("<REDACTED>");
    let text = line.to_string();
    view! {
        <div class="cli-line">
            <span class="cli-ln">{idx + 1}</span>
            <span class=cls>
                {text}
                {if has_secret {
                    Some(view! { <span class="secret-badge" style="margin-left:6px;">"🔒 REDACTED"</span> })
                } else {
                    None
                }}
            </span>
        </div>
    }
}

fn is_empty_json_val(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Null => true,
        serde_json::Value::String(s) => s.is_empty(),
        serde_json::Value::Array(a) => a.is_empty(),
        serde_json::Value::Object(m) => m.is_empty(),
        _ => false,
    }
}

fn drill_chip_html(kind: &str, name: &str, label: &str, extra_cls: &str, dev: &str) -> String {
    let cls = if extra_cls.is_empty() {
        "drill-chip mono".to_string()
    } else {
        format!("drill-chip mono {extra_cls}")
    };
    let dev_attr = if dev.is_empty() {
        String::new()
    } else {
        format!(" data-drill-device=\"{}\"", escape_html(dev))
    };
    format!(
        "<button type=\"button\" class=\"{cls}\" data-drill-kind=\"{}\" data-drill-name=\"{}\"{dev_attr}>{}</button>",
        escape_html(kind),
        escape_html(name),
        escape_html(label),
    )
}

fn map_structure_kind_to_drill(kind: &str) -> &str {
    match kind {
        "network_object_group" | "service_object_group" => "object_group",
        "as_path_access_list" => "as_path_list",
        "firewall_policy" => "zone_policy",
        other => other,
    }
}

fn infer_secret_category(key: &str) -> &'static str {
    let k = key.to_ascii_lowercase();
    if k.contains("bgp") {
        "BGP"
    } else if k.contains("ospf")
        || k.contains("isis")
        || k.contains("bfd")
        || k.contains("eigrp")
        || k.contains("rip")
    {
        "Routing"
    } else if k.contains("snmp") {
        "SNMP"
    } else if k.contains("tacacs")
        || k.contains("radius")
        || k.contains("aaa")
        || k.contains("user")
        || k.contains("enable")
    {
        "AAA"
    } else if k.contains("ntp") {
        "NTP"
    } else if k.contains("pki") || k.contains("tls") || k.contains("ssl") || k.contains("cert") {
        "PKI"
    } else if k.contains("ipsec") || k.contains("ike") || k.contains("vpn") {
        "VPN / Crypto"
    } else {
        "Secret"
    }
}

fn render_ssr_table(headers: &[&str], rows_html: &str) -> String {
    use std::fmt::Write as _;
    let mut out =
        String::from("<div class=\"table-wrap\" style=\"max-height:260px;\"><table><thead><tr>");
    for h in headers {
        let _ = write!(out, "<th>{}</th>", escape_html(h));
    }
    let _ = write!(out, "</tr></thead><tbody>{rows_html}</tbody></table></div>");
    out
}

fn render_ssr_card(title: &str, badge_html: &str, body_html: &str, testid: Option<&str>) -> String {
    let tid = testid.map_or_else(String::new, |t| {
        format!(" data-testid=\"{}\"", escape_html(t))
    });
    format!(
        "<div class=\"nm-card\"{tid}><div class=\"nm-card-title\"><span>{}</span>{badge_html}</div>{body_html}</div>",
        escape_html(title)
    )
}

fn render_dormant_structures_ssr(neutral: &serde_json::Value, dev: &str) -> String {
    use std::fmt::Write as _;
    let Some(items) = neutral
        .get("dormant_structures")
        .and_then(serde_json::Value::as_array)
        .filter(|a| !a.is_empty())
    else {
        return String::new();
    };
    let mut rows = String::new();
    for item in items {
        let kind = item
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let name = item
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let dkind = map_structure_kind_to_drill(kind);
        let _ = write!(
            rows,
            "<tr class=\"drill-row\" data-drill-kind=\"{}\" data-drill-name=\"{}\" data-drill-device=\"{}\"><td><span class=\"pill pill-warn mono\">{}</span></td><td class=\"mono\"><strong>{}</strong></td><td>{}</td></tr>",
            escape_html(dkind),
            escape_html(name),
            escape_html(dev),
            escape_html(&humanize_key(kind)),
            escape_html(name),
            drill_chip_html(dkind, name, "Inspect ↗", "", dev),
        );
    }
    render_ssr_card(
        "Dormant / Unused Structures",
        &format!(
            "<span class=\"pill pill-warn mono\">{} unused</span>",
            items.len()
        ),
        &render_ssr_table(&["Kind", "Structure Name", "Action"], &rows),
        Some("dormant-structures-section"),
    )
}

fn render_secrets_inventory_ssr(neutral: &serde_json::Value) -> String {
    use std::fmt::Write as _;
    let Some(secrets) = neutral
        .get("secrets")
        .and_then(serde_json::Value::as_object)
        .filter(|m| !m.is_empty())
    else {
        return String::new();
    };
    let mut keys: Vec<&String> = secrets.keys().collect();
    keys.sort();
    let mut rows = String::new();
    for k in &keys {
        let _ = write!(
            rows,
            "<tr><td class=\"mono\"><strong>{}</strong></td><td><span class=\"pill mono\">{}</span></td><td><span class=\"secret-badge\">🔒 REDACTED</span></td></tr>",
            escape_html(k),
            infer_secret_category(k),
        );
    }
    render_ssr_card(
        "Secrets Inventory",
        &format!(
            "<span class=\"secret-badge\">{} 🔒 REDACTED</span>",
            keys.len()
        ),
        &render_ssr_table(&["Secret Key", "Category", "Value"], &rows),
        Some("secrets-inventory"),
    )
}

fn render_remaining_keys_ssr(
    map: &serde_json::Map<String, serde_json::Value>,
    handled: &[&str],
) -> String {
    let mut out = String::new();
    for (k, v) in map {
        if handled.contains(&k.as_str()) || is_empty_json_val(v) {
            continue;
        }
        out.push_str(&render_ssr_card(
            &humanize_key(k),
            "",
            &render_structured_value(v, 0),
            None,
        ));
    }
    out
}

#[allow(clippy::too_many_lines)]
fn render_neutral_domain_ssr(neutral: &serde_json::Value, domain: &str, dev: &str) -> String {
    use std::fmt::Write as _;
    let data = neutral.get(domain);
    let Some(map) = data.and_then(serde_json::Value::as_object) else {
        if domain == "management" {
            return render_secrets_inventory_ssr(neutral);
        }
        return data.map_or_else(String::new, |v| render_structured_value(v, 0));
    };

    match domain {
        "system" => {
            let mut out = render_ssr_card(
                "System Identity",
                "<span class=\"pill pill-accent\">Ring 1</span>",
                &render_structured_value(&serde_json::Value::Object(map.clone()), 0),
                None,
            );
            out.push_str(&render_secrets_inventory_ssr(neutral));
            if let Some(custom) = neutral.get("custom").filter(|v| !is_empty_json_val(v)) {
                out.push_str(&render_ssr_card(
                    "Custom Metadata",
                    "<span class=\"pill mono\">custom</span>",
                    &render_structured_value(custom, 0),
                    None,
                ));
            }
            out
        }
        "routing" => {
            let mut out = String::new();
            for (key, title, badge, tid) in [
                (
                    "bgp_processes",
                    "BGP Processes",
                    "<span class=\"pill pill-accent\">BGP</span>",
                    None,
                ),
                (
                    "ospf_processes",
                    "OSPF Processes",
                    "<span class=\"pill pill-ok\">OSPF</span>",
                    None,
                ),
                (
                    "ospfv3_processes",
                    "OSPFv3 Processes",
                    "<span class=\"pill pill-ok\">OSPFv3</span>",
                    Some("routing-ospfv3"),
                ),
                (
                    "isis_processes",
                    "IS-IS Processes",
                    "<span class=\"pill pill-purple\">IS-IS</span>",
                    None,
                ),
                (
                    "eigrp_processes",
                    "EIGRP Processes",
                    "<span class=\"pill pill-accent\">EIGRP</span>",
                    Some("routing-eigrp"),
                ),
                (
                    "rip_processes",
                    "RIP Processes",
                    "<span class=\"pill pill-warn\">RIP</span>",
                    Some("routing-rip"),
                ),
                ("static_routes", "Static Routes", "", None),
            ] {
                if let Some(val) = map.get(key).filter(|v| !is_empty_json_val(v)) {
                    out.push_str(&render_ssr_card(
                        title,
                        badge,
                        &render_structured_value(val, 0),
                        tid,
                    ));
                }
            }
            if let Some(bfds) = map
                .get("bfd_profiles")
                .and_then(serde_json::Value::as_object)
                .filter(|m| !m.is_empty())
            {
                let mut rows = String::new();
                for (name, prof) in bfds {
                    let t = prof.get("timers");
                    let tx = t
                        .and_then(|x| x.get("desired_min_tx_ms"))
                        .and_then(serde_json::Value::as_u64)
                        .map_or_else(|| "—".to_string(), |n| n.to_string());
                    let rx = t
                        .and_then(|x| x.get("required_min_rx_ms"))
                        .and_then(serde_json::Value::as_u64)
                        .map_or_else(|| "—".to_string(), |n| n.to_string());
                    let mult = t
                        .and_then(|x| x.get("detect_multiplier"))
                        .and_then(serde_json::Value::as_u64)
                        .map_or_else(|| "—".to_string(), |n| n.to_string());
                    let auth = if prof.get("authentication_key").is_some_and(|v| !v.is_null()) {
                        "<span class=\"secret-badge\">🔒 REDACTED</span>"
                    } else {
                        "<span class=\"muted\">—</span>"
                    };
                    let _ = write!(
                        rows,
                        "<tr class=\"drill-row\" data-drill-kind=\"bfd_profile\" data-drill-name=\"{}\" data-drill-device=\"{}\"><td class=\"mono\"><strong>{}</strong></td><td class=\"mono\">{tx}</td><td class=\"mono\">{rx}</td><td class=\"mono\">{mult}</td><td>{auth}</td></tr>",
                        escape_html(name),
                        escape_html(dev),
                        escape_html(name),
                    );
                }
                out.push_str(&render_ssr_card(
                    "BFD Profiles",
                    &format!(
                        "<span class=\"pill pill-accent mono\">{}</span>",
                        bfds.len()
                    ),
                    &render_ssr_table(
                        &[
                            "Profile",
                            "Min TX (ms)",
                            "Min RX (ms)",
                            "Multiplier",
                            "Auth",
                        ],
                        &rows,
                    ),
                    Some("routing-bfd-profiles"),
                ));
            }
            if let Some(tracks) = map
                .get("track_objects")
                .and_then(serde_json::Value::as_object)
                .filter(|m| !m.is_empty())
            {
                let mut rows = String::new();
                for (id, obj) in tracks {
                    let kind_html = obj.get("kind").map_or_else(
                        || "<span class=\"muted\">—</span>".to_string(),
                        |k| render_structured_value(k, 0),
                    );
                    let _ = write!(
                        rows,
                        "<tr class=\"drill-row\" data-drill-kind=\"track_object\" data-drill-name=\"{}\" data-drill-device=\"{}\"><td class=\"mono\"><strong>{}</strong></td><td>{kind_html}</td></tr>",
                        escape_html(id),
                        escape_html(dev),
                        escape_html(id),
                    );
                }
                out.push_str(&render_ssr_card(
                    "Track Objects (IP SLA / Object Tracking)",
                    &format!(
                        "<span class=\"pill pill-accent mono\">{}</span>",
                        tracks.len()
                    ),
                    &render_ssr_table(&["Track ID", "Kind / Target"], &rows),
                    Some("routing-track-objects"),
                ));
            }
            if let Some(mc) = map.get("multicast").filter(|v| !is_empty_json_val(v)) {
                out.push_str(&render_ssr_card(
                    "Multicast (PIM / IGMP / MSDP / MVPN / BIER)",
                    "<span class=\"pill pill-purple\">Multicast</span>",
                    &render_structured_value(mc, 0),
                    Some("routing-multicast"),
                ));
            }
            out.push_str(&render_remaining_keys_ssr(
                map,
                &[
                    "bgp_processes",
                    "ospf_processes",
                    "ospfv3_processes",
                    "isis_processes",
                    "eigrp_processes",
                    "rip_processes",
                    "static_routes",
                    "bfd_profiles",
                    "track_objects",
                    "multicast",
                ],
            ));
            out
        }
        "switching" => {
            let mut out = String::new();
            for (key, title, badge, tid) in [
                (
                    "vlans",
                    "VLANs",
                    "<span class=\"pill pill-accent\">VLANs</span>",
                    None,
                ),
                (
                    "stp",
                    "Spanning Tree (STP)",
                    "<span class=\"pill pill-warn\">STP</span>",
                    None,
                ),
                (
                    "mlag",
                    "MLAG / vPC",
                    "<span class=\"pill pill-accent\">MLAG</span>",
                    None,
                ),
                (
                    "transparent_bridges",
                    "Transparent Bridges",
                    "<span class=\"pill pill-purple\">Bridges</span>",
                    Some("switching-transparent-bridges"),
                ),
            ] {
                if let Some(val) = map.get(key).filter(|v| !is_empty_json_val(v)) {
                    out.push_str(&render_ssr_card(
                        title,
                        badge,
                        &render_structured_value(val, 0),
                        tid,
                    ));
                }
            }
            out.push_str(&render_remaining_keys_ssr(
                map,
                &["vlans", "stp", "mlag", "transparent_bridges"],
            ));
            out
        }
        "security" => {
            let mut out = String::new();
            for (key, title, badge, tid) in [
                (
                    "ipv4_acls",
                    "IPv4 Access Control Lists",
                    "<span class=\"pill pill-accent\">IPv4</span>",
                    None,
                ),
                (
                    "ipv6_acls",
                    "IPv6 Access Control Lists",
                    "<span class=\"pill pill-accent\">IPv6</span>",
                    None,
                ),
                (
                    "network_object_groups",
                    "Network Object Groups",
                    "<span class=\"pill pill-purple\">Objects</span>",
                    None,
                ),
                (
                    "service_object_groups",
                    "Service Object Groups",
                    "<span class=\"pill pill-purple\">Services</span>",
                    None,
                ),
                (
                    "security_zones",
                    "Security Zones",
                    "<span class=\"pill pill-purple\">Zones</span>",
                    None,
                ),
                (
                    "nat_pools",
                    "NAT Pools",
                    "<span class=\"pill pill-ok\">NAT Pools</span>",
                    Some("security-nat-pools"),
                ),
                (
                    "nat_rules",
                    "NAT Rules",
                    "<span class=\"pill pill-ok\">NAT</span>",
                    Some("security-nat-rules"),
                ),
                (
                    "application_groups",
                    "Application Groups",
                    "<span class=\"pill pill-purple\">Apps</span>",
                    Some("security-application-groups"),
                ),
                (
                    "zone_policies",
                    "Zone Firewall Policies",
                    "<span class=\"pill pill-warn\">Firewall</span>",
                    Some("security-zone-policies"),
                ),
                (
                    "webfilter_profiles",
                    "Webfilter Profiles",
                    "<span class=\"pill pill-warn\">Webfilter</span>",
                    Some("security-webfilter-profiles"),
                ),
                (
                    "firewall_sessions",
                    "Firewall Sessions",
                    "<span class=\"pill pill-accent\">Stateful</span>",
                    Some("security-firewall-sessions"),
                ),
            ] {
                if let Some(val) = map.get(key).filter(|v| !is_empty_json_val(v)) {
                    out.push_str(&render_ssr_card(
                        title,
                        badge,
                        &render_structured_value(val, 0),
                        tid,
                    ));
                }
            }
            out.push_str(&render_remaining_keys_ssr(
                map,
                &[
                    "ipv4_acls",
                    "ipv6_acls",
                    "network_object_groups",
                    "service_object_groups",
                    "security_zones",
                    "nat_pools",
                    "nat_rules",
                    "application_groups",
                    "zone_policies",
                    "webfilter_profiles",
                    "firewall_sessions",
                ],
            ));
            out
        }
        "overlays" => {
            let mut out = String::new();
            for (key, title, badge, tid) in [
                (
                    "vxlan_vnis",
                    "VXLAN VNIs",
                    "<span class=\"pill pill-purple\">VXLAN</span>",
                    Some("overlays-vxlan-vnis"),
                ),
                (
                    "local_evpn_type2_routes",
                    "Local EVPN Type-2 Routes",
                    "<span class=\"pill pill-purple\">EVPN</span>",
                    Some("overlays-evpn-type2"),
                ),
                (
                    "mpls",
                    "MPLS / LDP / RSVP-TE / SR-MPLS",
                    "<span class=\"pill pill-accent\">MPLS</span>",
                    Some("overlays-mpls"),
                ),
                (
                    "srv6",
                    "SRv6 Locators / SIDs / TE",
                    "<span class=\"pill pill-purple\">SRv6</span>",
                    Some("overlays-srv6"),
                ),
                (
                    "sdwan_overlay",
                    "SD-WAN Overlay",
                    "<span class=\"pill pill-ok\">SD-WAN</span>",
                    Some("overlays-sdwan"),
                ),
                (
                    "pbr_policies",
                    "Policy-Based Routing (PBR) Policies",
                    "<span class=\"pill pill-ok\">PBR</span>",
                    Some("overlays-pbr-policies"),
                ),
            ] {
                if let Some(val) = map.get(key).filter(|v| !is_empty_json_val(v)) {
                    out.push_str(&render_ssr_card(
                        title,
                        badge,
                        &render_structured_value(val, 0),
                        tid,
                    ));
                }
            }
            out.push_str(&render_remaining_keys_ssr(
                map,
                &[
                    "vxlan_vnis",
                    "local_evpn_type2_routes",
                    "mpls",
                    "srv6",
                    "sdwan_overlay",
                    "pbr_policies",
                ],
            ));
            out
        }
        "services" => {
            let mut out = String::new();
            for (key, title, badge, tid) in [
                (
                    "virtual_servers",
                    "Virtual Servers (VIPs)",
                    "<span class=\"pill pill-accent\">VIP</span>",
                    Some("services-virtual-servers"),
                ),
                (
                    "lb_pools",
                    "Load Balancer Pools",
                    "<span class=\"pill pill-ok\">LB Pool</span>",
                    Some("services-lb-pools"),
                ),
                (
                    "qos_policy_maps",
                    "QoS Policy-Maps",
                    "<span class=\"pill pill-warn\">QoS</span>",
                    Some("services-qos-policy-maps"),
                ),
                (
                    "qos_class_maps",
                    "QoS Class-Maps",
                    "<span class=\"pill pill-warn\">QoS</span>",
                    Some("services-qos-class-maps"),
                ),
            ] {
                if let Some(val) = map.get(key).filter(|v| !is_empty_json_val(v)) {
                    out.push_str(&render_ssr_card(
                        title,
                        badge,
                        &render_structured_value(val, 0),
                        tid,
                    ));
                }
            }
            let nac_enabled = map
                .get("nac_global_enabled")
                .and_then(serde_json::Value::as_bool);
            let nac_roles = map.get("nac_user_roles").filter(|v| !is_empty_json_val(v));
            if nac_enabled.is_some() || nac_roles.is_some() {
                let badge = if nac_enabled == Some(true) {
                    "<span class=\"pill pill-ok\">NAC Global: Enabled</span>"
                } else {
                    "<span class=\"pill\">NAC Global: Disabled</span>"
                };
                let body = nac_roles.map_or_else(
                    || "<div class=\"muted\" style=\"font-size:12px;\">No NAC user roles defined.</div>".to_string(),
                    |v| render_structured_value(v, 0),
                );
                out.push_str(&render_ssr_card(
                    "Network Access Control (NAC / 802.1X)",
                    badge,
                    &body,
                    Some("services-nac"),
                ));
            }
            out.push_str(&render_remaining_keys_ssr(
                map,
                &[
                    "virtual_servers",
                    "lb_pools",
                    "qos_policy_maps",
                    "qos_class_maps",
                    "nac_global_enabled",
                    "nac_user_roles",
                ],
            ));
            out
        }
        "management" => {
            let mut out = String::new();
            for (key, title, badge, tid) in [
                (
                    "identity",
                    "Identity & Banners",
                    "<span class=\"pill pill-accent\">Identity</span>",
                    Some("mgmt-identity"),
                ),
                (
                    "time_and_naming",
                    "Time & Naming (NTP / DNS)",
                    "<span class=\"pill pill-accent\">NTP / DNS</span>",
                    Some("mgmt-time-naming"),
                ),
                (
                    "aaa",
                    "AAA & Local Users",
                    "<span class=\"secret-badge\">🔒 Redacted</span>",
                    Some("mgmt-aaa"),
                ),
                (
                    "access",
                    "Access Services (SSH / APIs / Lines)",
                    "<span class=\"pill pill-ok\">Access</span>",
                    Some("mgmt-access"),
                ),
                (
                    "observability",
                    "Observability (Syslog / SNMP / Flow / gNMI)",
                    "<span class=\"pill pill-purple\">Telemetry</span>",
                    Some("mgmt-observability"),
                ),
                (
                    "copp",
                    "Control Plane Policing (CoPP)",
                    "<span class=\"pill pill-warn\">CoPP</span>",
                    Some("mgmt-copp"),
                ),
                (
                    "pki",
                    "PKI & TLS Profiles",
                    "<span class=\"pill pill-purple\">PKI</span>",
                    Some("mgmt-pki"),
                ),
            ] {
                if let Some(val) = map.get(key).filter(|v| !is_empty_json_val(v)) {
                    out.push_str(&render_ssr_card(
                        title,
                        badge,
                        &render_structured_value(val, 0),
                        tid,
                    ));
                }
            }
            out.push_str(&render_secrets_inventory_ssr(neutral));
            out.push_str(&render_remaining_keys_ssr(
                map,
                &[
                    "identity",
                    "time_and_naming",
                    "aaa",
                    "access",
                    "observability",
                    "copp",
                    "pki",
                ],
            ));
            out
        }
        _ => render_structured_value(&serde_json::Value::Object(map.clone()), 0),
    }
}

fn domain_item_count(neutral: &serde_json::Value, slug: &str) -> usize {
    let base = neutral.get(slug).map_or(0, |val| match val {
        serde_json::Value::Null => 0,
        serde_json::Value::Array(arr) => arr.len(),
        serde_json::Value::Object(map) => {
            if matches!(slug, "vrfs" | "interfaces") {
                map.len()
            } else {
                map.values()
                    .map(|v| match v {
                        serde_json::Value::Array(a) => a.len(),
                        serde_json::Value::Object(o) => o.len(),
                        serde_json::Value::Null => 0,
                        _ => 1,
                    })
                    .sum()
            }
        }
        _ => 1,
    });
    if slug == "management" {
        let secrets_cnt = neutral
            .get("secrets")
            .and_then(serde_json::Value::as_object)
            .map_or(0, serde_json::Map::len);
        base + secrets_cnt
    } else {
        base
    }
}

#[allow(clippy::too_many_lines)]
fn render_explorer_section(data: &StudioPageData) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return empty_card(
            "3-Pane Provenance Explorer",
            "Load a snapshot, example, or JSON scenario to inspect its 3-Ring model.",
            None,
        )
        .into_any();
    };

    let dm = data.device_model.as_ref();
    let active_domain = data.query.active_domain().to_string();
    let active_device = dm
        .map(|m| m.device.clone())
        .or_else(|| snap.devices.first().cloned())
        .unwrap_or_default();
    let snap_id = snap.id.clone();

    let active_domain_val = dm.and_then(|m| m.neutral.get(&active_domain));
    let active_domain_empty = dm.is_none_or(|m| domain_item_count(&m.neutral, &active_domain) == 0);
    let domain_json = active_domain_val.map_or_else(
        || format!("{{ /* no '{active_domain}' configuration on {active_device} */ }}"),
        |val| json_pretty(val, "{}"),
    );
    let active_domain_ssr_html = dm
        .filter(|_| !active_domain_empty)
        .map_or_default(|m| render_neutral_domain_ssr(&m.neutral, &active_domain, &active_device));
    let dormant_ssr_html = dm.map_or_else(String::new, |m| {
        render_dormant_structures_ssr(&m.neutral, &active_device)
    });
    let vendor_ext_html = dm.and_then(|m| m.vendor_ext.as_ref()).map_or_else(
        || "<div class=\"muted\" style=\"font-size:12px;\">None</div>".to_string(),
        |v| {
            format!(
                "<div class=\"sv-root\">{}</div>{}",
                render_structured_value(v, 0),
                raw_json_details_html("vendor_ext", &json_pretty(v, "None"))
            )
        },
    );
    let cli_lines = dm.map_or_else(Vec::new, |m| m.source_cli_lines.clone());
    let residual_lines = dm.map_or_else(Vec::new, |m| m.residual_lines.clone());
    let residual_count = residual_lines.len();
    let residual_text = if residual_lines.is_empty() {
        "(zero unmodeled residual lines — 100% modeled)".to_string()
    } else {
        residual_lines.join("\n")
    };
    let verdict = dm.map_or_else(|| "proven".to_string(), |m| m.epistemic_verdict.clone());
    let verdict_cls = verdict_pill_class(&verdict);
    let translated_text = data.translation.as_ref().map(|t| {
        format!(
            "! Translated to {}\n{}",
            t.target_platform,
            t.rendered_lines.join("\n")
        )
    });

    let current_page = data.query.page.unwrap_or(1).max(1);
    let device_q = data.query.device_q.clone().unwrap_or_default();
    let (mut devices, total_matched, total_pages) =
        paginate_devices(&snap.devices, data.query.device_q.as_deref(), current_page);
    if !active_device.is_empty() && !devices.contains(&active_device) {
        devices.insert(0, active_device.clone());
    }

    view! {
        <div class="card">
            <form method="get" action="/" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <input type="hidden" name="snapshot" value=snap_id.clone()/>
                <input type="hidden" name="tab" value="explorer"/>
                <input type="hidden" name="domain" id="explorer-domain-input" value=active_domain.clone()/>
                {if snap.devices.len() > UI_PAGE_SIZE {
                    Some(view! {
                        <input type="text" name="device_q" value=device_q placeholder="Filter devices..." style="width:160px;"/>
                    })
                } else {
                    None
                }}
                <label class="muted">"Device"</label>
                <select name="device">
                    {devices.into_iter().map(|dev| {
                        let sel = dev == active_device;
                        let val = dev.clone();
                        view! { <option value=val selected=sel>{dev}</option> }
                    }).collect_view()}
                </select>
                {if total_pages > 1 {
                    Some(view! {
                        <span class="pill mono">{format!("Page {current_page}/{total_pages} ({} devs)", format_count(total_matched))}</span>
                    })
                } else {
                    None
                }}
                <label class="muted">"Translate to"</label>
                <select name="translate_to">
                    {[("", "-- none --"), ("ARISTA_EOS", "Arista EOS"), ("CISCO_IOS", "Cisco IOS"), ("CISCO_NXOS", "Cisco NX-OS"), ("CISCO_XR", "Cisco IOS-XR"), ("JUNIPER_JUNOS", "Juniper Junos"), ("VYOS", "VyOS")].into_iter().map(|(val, label)| view! {
                        <option value=val>{label}</option>
                    }).collect_view()}
                </select>
                <button type="submit" class="btn-sm">"Inspect"</button>
                <span class=verdict_cls>{format!("Epistemic: {verdict}")}</span>
                <span class="pill mono">{format!("Residuals: {residual_count}")}</span>
            </form>
        </div>

        <div class="grid-3-explorer resizable-split-3" id="explorer-split-grid" data-split-key="explorer_cols" data-split-default="1.2fr 1.15fr 0.9fr">
            <div class="card" data-testid="neutral-model-explorer">
                <div class="card-header">
                    <h3>"1. NeutralConfig (10 Domains)"</h3>
                    <span class="secret-badge">"🔒 Redacted"</span>
                </div>
                <div class="nm-tabs" id="explorer-domain-tabs" role="tablist" aria-label="NeutralConfig Domains">
                    {NEUTRAL_DOMAINS.iter().map(|&(slug, label)| {
                        let count = data
                            .device_model
                            .as_ref()
                            .map_or(0, |m| domain_item_count(&m.neutral, slug));
                        let q = StudioQuery {
                            snapshot: Some(snap_id.clone()),
                            tab: Some("explorer".to_string()),
                            device: Some(active_device.clone()),
                            domain: Some(slug.to_string()),
                            ..StudioQuery::default()
                        };
                        let href = format!("/?{}", q.to_query_string());
                        let is_act = slug == active_domain;
                        let cls = if is_act { "nm-tab active" } else { "nm-tab" };
                        let count_cls = if count > 0 { "pill pill-accent mono" } else { "pill mono" };
                        view! {
                            <a href=href class=cls data-domain-tab=slug role="tab" aria-selected=if is_act { "true" } else { "false" }>
                                <span>{label}</span>
                                <span class=count_cls style="padding:1px 6px;font-size:10.5px;">{count}</span>
                            </a>
                        }
                    }).collect_view()}
                </div>

                <div id="explorer-neutral-host" data-active-domain=active_domain.clone() style="margin-top:12px;">
                    {if active_domain_empty {
                        view! {
                            <div class="nm-empty">
                                {format!("No '{active_domain}' configuration modeled on {active_device}.")}
                            </div>
                        }.into_any()
                    } else {
                        view! { <div class="sv-root" inner_html=active_domain_ssr_html></div> }.into_any()
                    }}
                </div>

                {if dormant_ssr_html.is_empty() {
                    None
                } else {
                    Some(view! { <div style="margin-top:10px;" inner_html=dormant_ssr_html></div> })
                }}

                <details style="margin-top:12px;" id="explorer-raw-json-details">
                    <summary class="muted" style="cursor:pointer;margin-bottom:6px;font-weight:600;" id="explorer-raw-json-summary">
                        {format!("Raw JSON: {active_domain}")}
                    </summary>
                    <pre id="explorer-raw-json-pre" style="max-height:320px;">{domain_json}</pre>
                </details>
                <details style="margin-top:10px;">
                    <summary class="muted" style="cursor:pointer;margin-bottom:6px;font-weight:600;">"Ring 2 VendorExtension (Redacted)"</summary>
                    <div inner_html=vendor_ext_html style="margin-top:6px;"></div>
                </details>
            </div>

            <div class="panel-resize-handle panel-resize-col" data-testid="explorer-resize-1" data-resize-grid="explorer-split-grid" data-resize-col="0" title="Drag to resize panes · Double-click to reset"></div>

            <div class="card">
                <div class="card-header">
                    <h3>"2. Source HConfig CLI"</h3>
                    <div style="display:flex;gap:6px;align-items:center;">
                        <input type="text" id="cli-search-input" placeholder="Filter CLI..." style="width:140px;"/>
                        <button type="button" class="btn-ghost btn-sm" data-copy-target="cli-raw-block">"Copy"</button>
                    </div>
                </div>
                <pre class="cli-viewer" id="cli-raw-block">
                    {
                        let total_cli = cli_lines.len();
                        let clipped = total_cli > MAX_SSR_CLI_LINES;
                        view! {
                            {cli_lines.into_iter().take(MAX_SSR_CLI_LINES).enumerate().map(|(i, l)| render_cli_line_view(i, &l)).collect_view()}
                            {if clipped {
                                Some(view! {
                                    <div class="cli-line muted">
                                        {format!("… {} additional CLI line(s) truncated in SSR view", total_cli - MAX_SSR_CLI_LINES)}
                                    </div>
                                })
                            } else {
                                None
                            }}
                        }
                    }
                </pre>
            </div>

            <div class="panel-resize-handle panel-resize-col" data-testid="explorer-resize-2" data-resize-grid="explorer-split-grid" data-resize-col="1" title="Drag to resize panes · Double-click to reset"></div>

            <div class="card">
                <div class="card-header">
                    <h3>"3. ResidualConfig & UnknownsLedger"</h3>
                    <span class=if residual_count == 0 { "pill pill-ok" } else { "pill pill-warn" }>
                        {format!("{residual_count} lines")}
                    </span>
                </div>
                <pre style="max-height:260px;">{residual_text}</pre>
                {translated_text.map(|txt| view! {
                    <div style="margin-top:14px;">
                        <div class="card-header">
                            <h3>"Cross-Vendor translate_to() Preview"</h3>
                            <button type="button" class="btn-ghost btn-sm" data-copy-target="translated-cli-block">"Copy"</button>
                        </div>
                        <pre id="translated-cli-block" style="max-height:280px;">{txt}</pre>
                    </div>
                })}
            </div>
        </div>
    }
    .into_any()
}

struct NeutralQueryExample {
    category: &'static str,
    title: &'static str,
    path: &'static str,
    value_filter: &'static str,
    distinct: bool,
}

const NEUTRAL_QUERY_EXAMPLES: &[NeutralQueryExample] = &[
    NeutralQueryExample {
        category: "Management",
        title: "Distinct NTP servers across fleet",
        path: "management.time_and_naming.ntp_servers[*].address",
        value_filter: "",
        distinct: true,
    },
    NeutralQueryExample {
        category: "Management",
        title: "Devices using a specific NTP server",
        path: "management.time_and_naming.ntp_servers[*].address",
        value_filter: "172.17.19.19",
        distinct: false,
    },
    NeutralQueryExample {
        category: "Routing / BGP",
        title: "BGP local ASNs",
        path: "routing.bgp_processes[*].local_as",
        value_filter: "",
        distinct: true,
    },
    NeutralQueryExample {
        category: "Routing / BGP",
        title: "BGP peer remote ASNs",
        path: "routing.bgp_processes[*].neighbors[*].remote_as",
        value_filter: "",
        distinct: true,
    },
    NeutralQueryExample {
        category: "Interfaces",
        title: "Interfaces with jumbo MTU",
        path: "interfaces.*.mtu",
        value_filter: r"^9\d{3}$",
        distinct: false,
    },
    NeutralQueryExample {
        category: "Security / ACLs",
        title: "Inbound interface ACLs",
        path: "interfaces.*.security.ingress_ipv4_acl",
        value_filter: "",
        distinct: true,
    },
    NeutralQueryExample {
        category: "Overlays / VXLAN",
        title: "VXLAN VNIs deployed",
        path: "overlays.vxlan_vnis.*.vni",
        value_filter: "",
        distinct: true,
    },
    NeutralQueryExample {
        category: "Switching / MLAG",
        title: "MLAG / vPC domain IDs",
        path: "switching.mlag.domain_id",
        value_filter: "",
        distinct: true,
    },
    NeutralQueryExample {
        category: "Management",
        title: "AAA / TACACS server groups",
        path: "management.aaa.server_groups.*.protocol",
        value_filter: "",
        distinct: true,
    },
    NeutralQueryExample {
        category: "Management",
        title: "Syslog collectors",
        path: "management.observability.syslog_hosts[*].host",
        value_filter: "",
        distinct: true,
    },
    NeutralQueryExample {
        category: "Static Routes",
        title: "Static route next-hops",
        path: "routing.static_routes[*].next_hop",
        value_filter: "",
        distinct: true,
    },
    NeutralQueryExample {
        category: "Dormant Structures",
        title: "Dormant / unused structures",
        path: "dormant_structures[*].name",
        value_filter: "",
        distinct: true,
    },
];

fn render_sample_nodes_cell(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let (nodes_part, suffix) = trimmed
        .find(" (+")
        .map_or((trimmed, ""), |pos| (&trimmed[..pos], &trimmed[pos..]));
    let mut out = String::new();
    for node in nodes_part
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let esc = escape_html(node);
        out.push_str("<button type=\"button\" class=\"pill mono drill-chip\" data-drill-kind=\"device\" data-drill-name=\"");
        out.push_str(&esc);
        out.push_str("\">");
        out.push_str(&esc);
        out.push_str("</button> ");
    }
    if !suffix.is_empty() {
        out.push_str("<span class=\"muted\" style=\"font-size:11.5px;\">");
        out.push_str(&escape_html(suffix.trim()));
        out.push_str("</span>");
    }
    out
}

#[allow(clippy::too_many_lines)]
fn render_workbench_section(data: &StudioPageData) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return empty_card(
            "Schema-Driven Question Workbench",
            "Load a snapshot, example, or JSON scenario to run verification questions.",
            None,
        )
        .into_any();
    };

    let snap_id = snap.id.clone();
    let active_q = data
        .query
        .question
        .clone()
        .unwrap_or_else(|| "routes".to_string());
    let is_nq = active_q.eq_ignore_ascii_case("neutral_query");
    let node_filter = data.query.node_filter.clone().unwrap_or_default();
    let nq_path = data.query.path.clone().unwrap_or_default();
    let nq_filter = data.query.value_filter.clone().unwrap_or_default();
    let nq_distinct = data.query.distinct.unwrap_or(false);
    let (devices, _, _) = paginate_devices(
        &snap.devices,
        data.query.device_q.as_deref(),
        data.query.page.unwrap_or(1).max(1),
    );
    let presets = snap.preset_queries.clone();

    let rust_snippet = if is_nq {
        let mut params = serde_json::Map::new();
        params.insert(
            "path".to_string(),
            serde_json::Value::String(nq_path.clone()),
        );
        if !nq_filter.trim().is_empty() {
            params.insert(
                "value_filter".to_string(),
                serde_json::Value::String(nq_filter.clone()),
            );
        }
        if nq_distinct {
            params.insert("distinct".to_string(), serde_json::Value::Bool(true));
        }
        let payload = serde_json::json!({
            "question": "neutral_query",
            "nodes": if node_filter.trim().is_empty() { Vec::<String>::new() } else { vec![node_filter.clone()] },
            "params": params,
        });
        format!(
            "curl -X POST /api/v1/snapshots/{}/questions \\\n  -H 'content-type: application/json' \\\n  -d '{}'",
            url_encode(&snap_id),
            payload
        )
    } else {
        format!(
            "let net = Network::open(\"<snapshot_dir>\")?;\nlet table = net.routing().routes(\"{node_filter}\")?; // question: {active_q}"
        )
    };
    let mut csv_href = format!(
        "/ui/export.csv?snapshot={}&question={}&node_filter={}",
        url_encode(&snap_id),
        url_encode(&active_q),
        url_encode(&node_filter)
    );
    if is_nq {
        use std::fmt::Write as _;
        let _ = write!(
            csv_href,
            "&path={}&value_filter={}&distinct={}",
            url_encode(&nq_path),
            url_encode(&nq_filter),
            nq_distinct
        );
    }

    let (columns, rows, total_rows, verdict_str) =
        extract_answer_table_values(data.question_result.as_ref());
    let verdict_cls = verdict_pill_class(&verdict_str);
    let col_names_for_rows = columns.clone();
    let nq_controls_style = if is_nq { "" } else { "display:none;" };

    view! {
        <div class="card">
            <div class="card-header">
                <h2>"Schema-Driven Question Workbench"</h2>
                <span id="wb-verdict-pill" class=verdict_cls>{format!("Verdict: {verdict_str} · {total_rows} rows")}</span>
            </div>
            <form id="workbench-form" method="get" action="/" style="display:flex;flex-direction:column;gap:10px;">
                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
                    <input type="hidden" name="snapshot" value=snap_id.clone()/>
                    <input type="hidden" name="tab" value="workbench"/>
                    <select id="wb-question-select" name="question">
                        {SUPPORTED_QUESTIONS.iter().map(|q| {
                            let sel = *q == active_q;
                            view! { <option value=*q selected=sel>{*q}</option> }
                        }).collect_view()}
                    </select>
                    <input type="text" id="wb-node-filter" name="node_filter" list="studio-nodes" value=node_filter placeholder="Node glob / regex (optional)"/>
                    <datalist id="studio-nodes">
                        {devices.into_iter().map(|d| view! { <option value=d/> }).collect_view()}
                    </datalist>
                    <button type="submit" id="wb-run-btn" class="btn-sm">"▶ Run Question"</button>
                    <a id="wb-csv-link" class="btn btn-ghost btn-sm" href=csv_href>"Export CSV"</a>
                </div>
                <div id="nq-controls" class="nq-controls" style=nq_controls_style>
                    <div class="nq-field nq-field-path">
                        <div class="nq-label-row">
                            <label for="nq-path">"Field Path"</label>
                            <span class="nq-hint mono">"a.b · map.* · list[*]"</span>
                        </div>
                        <input
                            type="text"
                            id="nq-path"
                            name="path"
                            class="mono"
                            value=nq_path.clone()
                            placeholder="e.g. management.time_and_naming.ntp_servers[*].address"
                        />
                    </div>
                    <div class="nq-field nq-field-filter">
                        <label for="nq-filter">"Value Filter"</label>
                        <input
                            type="text"
                            id="nq-filter"
                            name="value_filter"
                            class="mono"
                            value=nq_filter.clone()
                            placeholder=r"optional exact, substring, or regex e.g. 172.17.19.19 or ^9\d{3}$"
                        />
                    </div>
                    <label class="nq-check" for="nq-distinct">
                        <input
                            type="checkbox"
                            id="nq-distinct"
                            name="distinct"
                            value="true"
                            checked=nq_distinct
                        />
                        <span>"Group & Count Distinct"</span>
                    </label>
                </div>
            </form>
            <div id="wb-error-banner" class="banner banner-err" style="display:none;margin-top:10px;"></div>
        </div>

        <div class="card" id="nq-examples-card">
            <div class="card-header">
                <h3>"Example Queries (Fleet Model Query)"</h3>
                <span class="pill pill-accent">{format!("{} examples · click to load & edit", NEUTRAL_QUERY_EXAMPLES.len())}</span>
            </div>
            <div class="nq-examples-grid">
                {NEUTRAL_QUERY_EXAMPLES.iter().map(|ex| {
                    let is_active = is_nq
                        && nq_path.trim() == ex.path
                        && nq_filter.trim() == ex.value_filter
                        && nq_distinct == ex.distinct;
                    let cls = if is_active { "nq-chip active" } else { "nq-chip" };
                    let distinct_attr = if ex.distinct { "true" } else { "false" };
                    view! {
                        <button
                            type="button"
                            class=cls
                            data-nq-example="true"
                            data-nq-path=ex.path
                            data-nq-filter=ex.value_filter
                            data-nq-distinct=distinct_attr
                        >
                            <div class="nq-chip-top">
                                <span class="pill nq-chip-cat">{ex.category}</span>
                                {if ex.distinct {
                                    Some(view! { <span class="pill pill-accent">"distinct"</span> })
                                } else {
                                    None
                                }}
                            </div>
                            <div class="nq-chip-title">{ex.title}</div>
                            <div class="nq-chip-path mono">{ex.path}</div>
                        </button>
                    }
                }).collect_view()}
            </div>
        </div>

        {if presets.is_empty() {
            None
        } else {
            Some(view! {
                <div class="card">
                    <div class="card-header">
                        <h3>"Preset Queries from Loaded JSON Scenario"</h3>
                        <span class="pill pill-accent">{format!("{} presets", presets.len())}</span>
                    </div>
                    <div class="lens-bar">
                        {presets.into_iter().map(|p| {
                            let pq = StudioQuery {
                                snapshot: Some(snap_id.clone()),
                                tab: Some("workbench".to_string()),
                                question: Some(p.question.clone()),
                                ..StudioQuery::default()
                            };
                            let href = format!("/?{}", pq.to_query_string());
                            let cls = if p.question == active_q { "lens-pill active" } else { "lens-pill" };
                            view! { <a class=cls href=href>{p.name}</a> }
                        }).collect_view()}
                    </div>
                </div>
            })
        }}

        <div class="card">
            <div class="card-header">
                <h3 id="wb-table-title">{format!("AnswerTable: {active_q}")}</h3>
                <input type="text" data-table-filter="workbench-table" placeholder="Filter rows..." style="width:220px;"/>
            </div>
            <div class="table-wrap">
                <table id="workbench-table" data-sortable="true">
                    <thead>
                        <tr>
                            {columns.into_iter().map(|c| view! { <th>{c}</th> }).collect_view()}
                        </tr>
                    </thead>
                    <tbody>
                        {rows.into_iter().take(250).map(|row| {
                            let cols_ref = col_names_for_rows.clone();
                            view! {
                                <tr>
                                    {row.into_iter().enumerate().map(|(ci, val)| {
                                        let col_lower = cols_ref.get(ci).map_or_else(String::new, |c| c.to_ascii_lowercase());
                                        if let Some(s) = val.as_str() {
                                            let lower = s.to_ascii_lowercase();
                                            if matches!(lower.as_str(), "unique_match" | "compatible" | "permit" | "accepted" | "deny" | "dropped" | "incompatible" | "no_route" | "proven" | "conditional" | "unverifiable") {
                                                let cls = verdict_pill_class(&lower);
                                                return view! { <td><span class=cls>{s.to_string()}</span></td> }.into_any();
                                            }
                                            if matches!(col_lower.as_str(), "node" | "device" | "hostname" | "local_node" | "remote_node") && !s.is_empty() {
                                                let name = s.to_string();
                                                let name_attr = name.clone();
                                                return view! {
                                                    <td class="mono">
                                                        <button type="button" class="pill mono drill-chip" data-drill-kind="device" data-drill-name=name_attr>{name}</button>
                                                    </td>
                                                }.into_any();
                                            }
                                            if matches!(col_lower.as_str(), "samplenodes" | "sample_nodes") && !s.is_empty() {
                                                let html = render_sample_nodes_cell(s);
                                                return view! { <td class="mono" inner_html=html></td> }.into_any();
                                            }
                                            return view! { <td class="mono">{s.to_string()}</td> }.into_any();
                                        }
                                        let html = render_structured_value(&val, 0);
                                        view! { <td inner_html=html></td> }.into_any()
                                    }).collect_view()}
                                </tr>
                            }
                        }).collect_view()}
                    </tbody>
                </table>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <h3>"Copy as Rust / CLI"</h3>
                <button type="button" class="btn-ghost btn-sm" data-copy-target="rust-snippet-pre">"Copy Snippet"</button>
            </div>
            <pre id="rust-snippet-pre">{rust_snippet}</pre>
        </div>
    }
    .into_any()
}

fn extract_answer_table_values(
    resp: Option<&QuestionResponse>,
) -> (Vec<String>, Vec<Vec<serde_json::Value>>, usize, String) {
    let Some(r) = resp else {
        return (Vec::new(), Vec::new(), 0, "proven".to_string());
    };
    let (cols, rows, total_rows) = extract_table_raw(&r.table, Some(250));
    (cols, rows, total_rows, r.epistemic_verdict.clone())
}

#[allow(clippy::too_many_lines)]
fn render_health_section(data: &StudioPageData) -> impl IntoView {
    let Some(health) = &data.fleet_health else {
        return empty_card(
            "Fleet Health Dashboard",
            "Load a snapshot to inspect Site Symmetry cohorts, Resiliency issues, Control-Plane Security, and Unknowns coverage.",
            None,
        )
        .into_any();
    };

    let total_devices = data.active_snapshot.as_ref().map_or(0, |s| s.devices.len());
    let sym_arr = |k: &str| {
        health
            .symmetry
            .get(k)
            .and_then(serde_json::Value::as_array)
            .map_or_default(Vec::as_slice)
    };
    let (cohorts_raw, snowflakes_raw) = (sym_arr("cohorts"), sym_arr("snowflakes"));
    let (cohort_count, snowflake_count) = (cohorts_raw.len(), snowflakes_raw.len());
    let resiliency_count = health.resiliency_issues.as_array().map_or(0, Vec::len);
    let cp_count = health.control_plane_findings.as_array().map_or(0, Vec::len);

    let snap_id = data
        .active_snapshot
        .as_ref()
        .map_or_else(String::new, |s| s.id.clone());
    let is_lazy_overview = health
        .symmetry
        .get("mode")
        .and_then(serde_json::Value::as_str)
        == Some("lazy_overview");
    let cohorts_json = json_pretty_bounded(&health.symmetry, "{}", MAX_SSR_JSON_PREVIEW_BYTES);
    let folded_canvas_href =
        data.query
            .topology_href(&snap_id, data.query.active_lens(), true, false);

    view! {
        {if is_lazy_overview {
            Some(view! {
                <div class="epistemic-banner" data-testid="health-lazy-banner" style="margin-bottom:12px;">
                    <strong style="font-size:13px;">"Large-Fleet Lazy Health Overview"</strong>
                    <div class="muted" style="font-size:12px;margin-top:2px;">
                        {format!(
                            "Showing zero-hydration site/role cohorts across {} devices without running full-fleet control-plane convergence. Expand a cohort on the Topology Canvas or run a node-scoped query to inspect per-device findings.",
                            format_count(total_devices)
                        )}
                    </div>
                </div>
            })
        } else {
            None
        }}
        <div class="grid-kpi" data-testid="fleet-kpi-grid">
            {kpi_card("Fleet Devices", total_devices.to_string(), "Active snapshot inventory", None, "")}
            {kpi_card("Symmetry Cohorts", cohort_count.to_string(), "Isomorphic site groups", None, "color:var(--accent);")}
            {kpi_card("Snowflakes", snowflake_count.to_string(), "Structural drift outliers", None, status_color(snowflake_count, "color:var(--warn);"))}
            {kpi_card("Resiliency Issues", resiliency_count.to_string(), "SPOF & redundancy checks", None, status_color(resiliency_count, "color:var(--err);"))}
            {kpi_card("Control-Plane Findings", cp_count.to_string(), "BGP / OSPF / Auth posture", None, status_color(cp_count, "color:var(--warn);"))}
        </div>

        <div class="grid-2">
            <div class="card">
                <div class="card-header">
                    <h3>"Site Symmetry & Snowflakes"</h3>
                    <div style="display:flex;gap:6px;align-items:center;">
                        <span class="pill pill-accent">{format!("{cohort_count} cohorts · {snowflake_count} snowflakes")}</span>
                        <a class="btn btn-ghost btn-sm" href=folded_canvas_href>"Open Folded Canvas"</a>
                    </div>
                </div>
                {cohorts_raw.iter().take(MAX_SSR_HEALTH_COHORTS).map(|c| {
                    let cid = json_str(c, "cohort_id", "cohort").to_string();
                    let canon = json_str(c, "canonical_site", &cid).to_string();
                    let members = json_str_vec(c, "members");
                    let count = c
                        .get("member_count")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(members.len());
                    let shown = members.len().min(MAX_SSR_HEALTH_MEMBERS_PER_COHORT);
                    let remaining = count.saturating_sub(shown);
                    view! {
                        <div class="cohort-card">
                            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                                <strong class="mono">{format!("{canon} ({cid})")}</strong>
                                <span class="pill pill-accent mono">{format!("×{count}")}</span>
                            </div>
                            <div style="display:flex;flex-wrap:wrap;gap:5px;">
                                {members.into_iter().take(MAX_SSR_HEALTH_MEMBERS_PER_COHORT).map(|m| view! { <span class="pill mono">{m}</span> }).collect_view()}
                                {if remaining > 0 {
                                    Some(view! { <span class="pill muted mono">{format!("+{remaining} more")}</span> })
                                } else {
                                    None
                                }}
                            </div>
                        </div>
                    }
                }).collect_view()}
                {snowflakes_raw.iter().take(MAX_SSR_HEALTH_SNOWFLAKES).map(|sf| {
                    let site = json_str(sf, "site", "unknown").to_string();
                    let missing = json_str_vec(sf, "missing_features");
                    let extra = json_str_vec(sf, "extra_features");
                    view! {
                        <div class="cohort-card is-snowflake">
                            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                                <strong class="mono">{format!("❄ {site}")}</strong>
                                <span class="pill pill-warn">"Snowflake"</span>
                            </div>
                            <div class="mono" style="font-size:11.5px;">
                                {missing.into_iter().map(|m| view! { <div style="color:var(--err);">{format!("- {m}")}</div> }).collect_view()}
                                {extra.into_iter().map(|e| view! { <div style="color:var(--ok);">{format!("+ {e}")}</div> }).collect_view()}
                            </div>
                        </div>
                    }
                }).collect_view()}
                <details style="margin-top:10px;">
                    <summary class="muted" style="cursor:pointer;font-size:12px;">"Raw Symmetry JSON"</summary>
                    <pre style="max-height:280px;margin-top:6px;">{cohorts_json}</pre>
                </details>
            </div>
            <div class="card">
                <div class="card-header">
                    <h3>"Resiliency Scanner & Control-Plane Security"</h3>
                    <span class="pill">{format!("{} total findings", resiliency_count + cp_count)}</span>
                </div>
                {finding_block("Resiliency Issues", resiliency_count, "✓ Zero resiliency issues detected", &health.resiliency_issues, "resiliency_issues", true)}
                {finding_block("Control-Plane Posture", cp_count, "✓ Zero control-plane security findings", &health.control_plane_findings, "control_plane_findings", false)}
            </div>
        </div>
    }
    .into_any()
}

#[allow(clippy::too_many_lines)]
fn render_assertions_section(data: &StudioPageData) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return empty_card(
            "Assertions (Pass / Fail)",
            "Load a snapshot, example, or JSON scenario to evaluate built-in, scenario, and custom audit assertions.",
            Some("assertions-view"),
        )
        .into_any();
    };

    let snap_id = snap.id.clone();
    let total = data.assertions.len();
    let passed_cnt = data.assertions.iter().filter(|a| a.passed).count();
    let failed_cnt = total.saturating_sub(passed_cnt);
    let pass_rate = (passed_cnt * 100).checked_div(total).unwrap_or(100);
    let items = data.assertions.clone();

    view! {
        <div data-testid="assertions-view" id="assertions-view" data-snapshot=snap_id>
            <div class="grid-kpi" data-testid="assertions-kpi-grid">
                {kpi_card("Total Assertions", total.to_string(), "Built-in + scenario checks", Some("assert-kpi-total"), "")}
                {kpi_card("Passed", passed_cnt.to_string(), "Verified invariants", Some("assert-kpi-passed"), "color:var(--ok);")}
                {kpi_card("Failed", failed_cnt.to_string(), "Floated to top for triage", Some("assert-kpi-failed"), status_color(failed_cnt, "color:var(--err);"))}
                {kpi_card("Pass Rate", format!("{pass_rate}%"), "Snapshot compliance score", Some("assert-kpi-rate"), "color:var(--accent);")}
            </div>

            <div class="card">
                <div class="card-header">
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                        <h2>"Assertions Checklist (Pass / Fail)"</h2>
                        <span class="pill" id="assertions-source-pill">"Live + Built-In"</span>
                    </div>
                    <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                        {[("all", "All"), ("failed", "Failed Only"), ("routing", "Routing"), ("security", "Security"), ("resiliency", "Resiliency"), ("hygiene", "Hygiene"), ("scenario", "Scenario")].into_iter().map(|(slug, label)| {
                            let cls = if slug == "all" { "lens-pill active" } else { "lens-pill" };
                            view! { <button type="button" class=cls data-assert-filter=slug>{label}</button> }
                        }).collect_view()}
                        <button type="button" class="btn-sm" id="assertions-rerun-btn">"↻ Re-run Assertions"</button>
                    </div>
                </div>

                <div id="assertions-list" data-testid="assertions-list" style="display:flex;flex-direction:column;gap:8px;">
                    {items.into_iter().map(|item| {
                        let row_cls = if item.passed { "assertion-row is-pass" } else { "assertion-row is-fail" };
                        let badge_cls = if item.passed { "pill pill-ok assertion-badge-pass" } else { "pill pill-err assertion-badge-fail" };
                        let badge_txt = if item.passed { "PASS" } else { "FAIL" };
                        let cat = item.category.clone();
                        let passed_attr = if item.passed { "true" } else { "false" };
                        let details_html = render_json_or_text_details(&item.details, "witness");
                        view! {
                            <div class=row_cls data-assert-cat=cat data-assert-passed=passed_attr>
                                <div class="assertion-row-head">
                                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                                        <span class=badge_cls>{badge_txt}</span>
                                        <strong style="font-size:13.5px;">{item.name}</strong>
                                        <span class="pill mono">{item.category}</span>
                                        <span class="pill">{item.severity}</span>
                                    </div>
                                    <span class="muted" style="font-size:12px;">{item.summary}</span>
                                </div>
                                <details class="assertion-details" open=!item.passed>
                                    <summary class="muted" style="cursor:pointer;font-size:11.5px;margin-top:6px;">"Witness & Expected vs. Actual"</summary>
                                    <div class="kv-grid" style="margin:8px 0;">
                                        <span class="kv-key">"Expected"</span><span class="kv-val">{item.expected}</span>
                                        <span class="kv-key">"Actual"</span><span class="kv-val">{item.actual}</span>
                                    </div>
                                    <div inner_html=details_html></div>
                                </details>
                            </div>
                        }
                    }).collect_view()}
                </div>
            </div>

            <div class="card">
                <div class="card-header">
                    <h3>"Run Custom JSON Audit Policy"</h3>
                    <span class="pill pill-purple">"NetworkAuditSuite JSON"</span>
                </div>
                <form id="assertions-custom-form" style="display:flex;flex-direction:column;gap:8px;">
                    <textarea id="assertions-custom-json" rows="5" class="mono" placeholder="{\"name\": \"custom-policy\", \"assertions\": []}"></textarea>
                    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                        <button type="submit" class="btn-sm" id="assertions-custom-run-btn">"▶ Evaluate Custom Audit Policy"</button>
                        <span id="assertions-custom-status" class="muted" style="font-size:12px;"></span>
                    </div>
                </form>
            </div>
        </div>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compress_vlan_ranges_handles_empty_single_contiguous_and_unsorted() {
        assert_eq!(compress_vlan_ranges(&[]), Vec::<(u16, u16)>::new());
        assert_eq!(compress_vlan_ranges(&[100]), vec![(100, 100)]);
        assert_eq!(
            compress_vlan_ranges(&[10, 12, 11, 10, 1, 2, 3, 200, 201]),
            vec![(1, 3), (10, 12), (200, 201)]
        );
        let all: Vec<u16> = (1..=4094).collect();
        assert_eq!(compress_vlan_ranges(&all), vec![(1, 4094)]);
    }

    #[test]
    fn stp_vlan_priorities_groups_by_priority_and_compresses_4094_vlans() {
        let mut prio_map = serde_json::Map::new();
        for v in 1u16..=4094 {
            let p = if (1..=50).contains(&v) || (100..=200).contains(&v) {
                4096
            } else {
                32768
            };
            prio_map.insert(v.to_string(), serde_json::json!(p));
        }
        let html = render_stp_vlan_priorities_html(&prio_map);
        assert!(html.contains("data-testid=\"stp-vlan-priorities\""));
        assert!(html.contains("Priority 4096 · Root"));
        assert!(html.contains("pill-ok"));
        assert!(html.contains("1\u{2013}50"));
        assert!(html.contains("100\u{2013}200"));
        assert!(html.contains("(151 VLANs)"));
        assert!(html.contains("Priority 32768 · Default"));
        assert!(html.contains("51\u{2013}99"));
        assert!(html.contains("201\u{2013}4094"));
        assert!(html.contains("(3,943 VLANs)"));
        // Sorted ascending by priority: 4096 appears before 32768
        let pos_4096 = html.find("Priority 4096").expect("4096 present");
        let pos_32768 = html.find("Priority 32768").expect("32768 present");
        assert!(pos_4096 < pos_32768);
        // Must be compact, nowhere near dumping 4,094 individual entries
        assert!(
            html.len() < 4096,
            "expected compact HTML, got {} bytes",
            html.len()
        );
    }

    #[test]
    fn stp_vlan_priorities_renders_clickable_chips_for_small_sets_and_details_for_many_ranges() {
        let mut prio_map = serde_json::Map::new();
        for v in [10u16, 20, 30] {
            prio_map.insert(v.to_string(), serde_json::json!(8192));
        }
        // 15 disjoint non-contiguous VLANs (15 > 12 chip threshold AND 15 > 8 inline range limit)
        for idx in 0u16..15 {
            prio_map.insert((100 + idx * 10).to_string(), serde_json::json!(16384));
        }
        let html = render_stp_vlan_priorities_html(&prio_map);
        assert!(html.contains("Priority 8192 · Secondary"));
        assert!(html.contains("data-drill-kind=\"vlan\" data-drill-name=\"10\""));
        assert!(html.contains("data-drill-kind=\"vlan\" data-drill-name=\"20\""));
        assert!(html.contains("data-drill-kind=\"vlan\" data-drill-name=\"30\""));
        assert!(html.contains("Priority 16384"));
        assert!(html.contains("<details class=\"stp-ranges-details\">"));
        assert!(html.contains("Show all 15 ranges (15 VLANs)"));
    }

    #[test]
    fn render_structured_value_summarizes_stp_vlan_priorities_in_switching_domain() {
        let mut prio_map = serde_json::Map::new();
        for v in 1u16..=200 {
            prio_map.insert(v.to_string(), serde_json::json!(4096));
        }
        let switching = serde_json::json!({
            "stp": {
                "mode": "rapid_pvst",
                "vlan_priorities": prio_map,
            }
        });
        let html = render_structured_value(&switching, 0);
        assert!(html.contains("data-testid=\"stp-vlan-priorities\""));
        assert!(html.contains("1\u{2013}200"));
        assert!(html.contains("(200 VLANs)"));
        assert!(
            !html.contains("<span class=\"kv-key\">150</span>"),
            "must never dump individual VLAN keys for vlan_priorities"
        );
    }
}
