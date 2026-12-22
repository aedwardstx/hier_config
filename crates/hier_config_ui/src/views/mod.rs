//! `SafeHtml` SSR views for the `hier_config` Studio UI (zero Leptos dependencies).

#![allow(clippy::cognitive_complexity)]

mod assertions;
mod explorer;
mod health;
mod shell;
mod structured;
mod topology;
mod workbench;

use hier_config_runtime::{DatasetCatalogEntry, Principal};
use hier_config_server::{
    DeviceModelResponse, FleetHealthResponse, QuestionResponse, SnapshotSummary, StageDiffResponse,
    StageRemediationResponse, TranslateDeviceResponse,
};
use hier_config_viz::VisualGraph;

use crate::html::{SafeHtml, safe_script_json};
use crate::state::{AssertionItem, StudioQuery};

pub(super) const UI_PAGE_SIZE: usize = 100;
pub(super) const LARGE_FLEET_UI_THRESHOLD: usize = 200;
pub(super) const MAX_SSR_CLI_LINES: usize = 2_000;
pub(super) const MAX_SSR_HEALTH_COHORTS: usize = UI_PAGE_SIZE;
pub(super) const MAX_SSR_HEALTH_MEMBERS_PER_COHORT: usize = 20;
pub(super) const MAX_SSR_HEALTH_SNOWFLAKES: usize = UI_PAGE_SIZE;
pub(super) const MAX_SSR_JSON_PREVIEW_BYTES: usize = 16 * 1024;

/// Complete view-model passed to [`render_studio_html`].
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

/// Renders the complete `SafeHtml` SSR HTML5 document for `hier_config` Studio.
#[must_use]
#[allow(clippy::needless_pass_by_value)]
pub fn render_studio_html(data: StudioPageData) -> String {
    shell::render_document(&data)
}

pub(super) fn format_count(n: usize) -> String {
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

pub(super) fn paginate_devices(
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

pub(super) fn extract_table_raw(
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

pub(super) fn json_str<'a>(obj: &'a serde_json::Value, key: &str, default: &'a str) -> &'a str {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or(default)
}

pub(super) fn json_pretty(val: &impl serde::Serialize, fallback: &str) -> String {
    serde_json::to_string_pretty(val).unwrap_or_else(|_| fallback.to_string())
}

pub(super) fn json_pretty_bounded(
    val: &impl serde::Serialize,
    fallback: &str,
    max_bytes: usize,
) -> String {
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

pub(super) fn json_str_vec(obj: &serde_json::Value, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
}

pub(super) const fn status_color(count: usize, nonzero_style: &'static str) -> &'static str {
    if count > 0 {
        nonzero_style
    } else {
        "color:var(--ok);"
    }
}

pub(super) fn verdict_pill_class(verdict: &str) -> &'static str {
    match verdict.to_ascii_lowercase().as_str() {
        "unverifiable" | "down" | "deny" | "dropped" | "incompatible" | "no_route" => {
            "pill pill-err"
        }
        "conditional" | "degraded" | "blocked" | "half_open" => "pill pill-warn",
        "proven" | "up" | "permit" | "accepted" | "unique_match" | "compatible" => "pill pill-ok",
        _ => "pill",
    }
}

pub(super) fn push_scan_progress(out: &mut SafeHtml, prefix: &str, margin: &str, status: &str) {
    out.elem("div", &[("id", &format!("{prefix}-scan-progress")), ("style", &format!("display:none;{margin}"))], |prog| {
        prog.elem("div", &[("style", "display:flex;justify-content:space-between;font-size:11.5px;margin-bottom:4px;")], |top| {
            top.text_elem("span", &[("id", &format!("{prefix}-scan-status")), ("class", "mono muted")], status);
            top.text_elem("span", &[("id", &format!("{prefix}-scan-pct")), ("class", "mono")], "0%");
        });
        prog.elem("div", &[("style", "height:6px;border-radius:999px;background:var(--surface);overflow:hidden;border:1px solid var(--border);")], |bar| {
            bar.text_elem("div", &[("id", &format!("{prefix}-scan-bar")), ("style", "height:100%;width:0%;background:var(--accent);transition:width 180ms ease;")], "");
        });
    });
}

pub(super) fn push_kpi_card(
    out: &mut SafeHtml,
    label: &str,
    value: &str,
    sub: &str,
    id: Option<&str>,
    style: &str,
) {
    out.elem("div", &[("class", "kpi-card")], |h| {
        h.text_elem("div", &[("class", "kpi-label")], label);
        h.open_with("div", |a| {
            a.attr("class", "kpi-value");
            a.opt_attr("id", id);
            if !style.is_empty() {
                a.attr("style", style);
            }
        });
        h.push_text(value);
        h.close("div");
        h.text_elem("div", &[("class", "kpi-sub")], sub);
    });
}

pub(super) fn push_empty_card(out: &mut SafeHtml, title: &str, body: &str, testid: Option<&str>) {
    out.open_with("div", |a| {
        a.attr("class", "card");
        a.opt_attr("data-testid", testid);
    });
    out.text_elem("h2", &[], title);
    out.text_elem("p", &[("class", "muted")], body);
    out.close("div");
}

pub(super) fn push_diff_box(out: &mut SafeHtml, label: &str, count: usize, cls: &str, style: &str) {
    out.elem("div", &[("class", cls)], |h| {
        h.text_elem("div", &[("class", "kpi-label")], label);
        h.text_elem(
            "div",
            &[("class", "kpi-value"), ("style", style)],
            &count.to_string(),
        );
    });
}

fn push_pagination_size_select(out: &mut SafeHtml, key: &str, eff_size: usize) {
    out.elem(
        "label",
        &[
            ("class", "muted"),
            (
                "style",
                "font-size:11.5px;display:flex;align-items:center;gap:4px;",
            ),
        ],
        |lbl| {
            lbl.push_text("Per page ");
            lbl.elem(
                "select",
                &[
                    ("data-paginate-size", key),
                    ("aria-label", "Items per page"),
                    ("style", "font-size:12px;padding:2px 6px;"),
                ],
                |sel| {
                    for opt in [50_usize, 100, 250] {
                        let val_str = opt.to_string();
                        sel.open_with("option", |o| {
                            o.attr("value", &val_str);
                            o.bool_attr("selected", opt == eff_size);
                        });
                        sel.push_text(&val_str);
                        sel.close("option");
                    }
                },
            );
        },
    );
}

pub(super) fn push_pagination_bar(
    out: &mut SafeHtml,
    key: &str,
    total: usize,
    page_size: usize,
    include_filter: bool,
) {
    let eff_size = page_size.max(1);
    let total_pages = total.div_ceil(eff_size).max(1);
    let end = total.min(eff_size);
    let summary = if total == 0 {
        "Showing 0 of 0 · Page 1/1".to_string()
    } else {
        format!(
            "Showing 1\u{2013}{} of {} · Page 1/{}",
            format_count(end),
            format_count(total),
            format_count(total_pages)
        )
    };
    let testid = format!("paginate-bar-{key}");
    out.elem(
        "div",
        &[
            ("class", "paginate-bar"),
            ("data-paginate-bar", key),
            ("data-testid", &testid),
            (
                "style",
                "display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-top:10px;padding-top:8px;border-top:1px solid var(--border);font-size:12px;",
            ),
        ],
        |bar| {
            bar.elem(
                "div",
                &[("style", "display:flex;align-items:center;gap:8px;flex-wrap:wrap;")],
                |left| {
                    left.text_elem(
                        "span",
                        &[("class", "muted mono"), ("data-paginate-summary", key)],
                        &summary,
                    );
                    if include_filter {
                        left.void_elem(
                            "input",
                            &[
                                ("type", "search"),
                                ("data-paginate-filter", key),
                                ("placeholder", "Quick filter..."),
                                ("aria-label", "Filter items"),
                                ("style", "width:180px;font-size:12px;padding:3px 8px;"),
                            ],
                        );
                    }
                },
            );
            bar.elem(
                "div",
                &[("style", "display:flex;align-items:center;gap:6px;flex-wrap:wrap;")],
                |right| {
                    push_pagination_size_select(right, key, eff_size);
                    for (attr, label, disabled) in [
                        ("data-paginate-prev", "← Prev", true),
                        ("data-paginate-next", "Next →", total_pages <= 1),
                    ] {
                        right.open_with("button", |b| {
                            b.attr("type", "button");
                            b.attr("class", "btn btn-ghost btn-sm");
                            b.attr(attr, key);
                            b.bool_attr("disabled", disabled);
                        });
                        right.push_text(label);
                        right.close("button");
                    }
                },
            );
        },
    );
}

pub(super) fn push_paginate_json_script(
    out: &mut SafeHtml,
    key: &str,
    kind: &str,
    val: &impl serde::Serialize,
) {
    let raw = safe_script_json(val);
    out.open(
        "script",
        &[
            ("type", "application/json"),
            ("data-paginate-source", key),
            ("data-paginate-kind", kind),
        ],
    );
    out.push_raw(&raw);
    out.close("script");
}

pub(super) fn push_finding_block(
    out: &mut SafeHtml,
    title: &str,
    count: usize,
    empty_msg: &str,
    val: &serde_json::Value,
    raw_slug: &str,
    mb: bool,
) {
    out.text_elem(
        "h4",
        &[
            ("class", "muted"),
            (
                "style",
                "font-size:11.5px;text-transform:uppercase;margin:0 0 8px 0;",
            ),
        ],
        title,
    );
    if count == 0 {
        out.open_with("div", |a| {
            a.attr("class", "empty-ok");
            if mb {
                a.attr("style", "margin-bottom:14px;");
            }
        });
        out.push_text(empty_msg);
        out.close("div");
    } else {
        out.elem("div", &[], |h| {
            h.open_with("div", |a| {
                a.attr("class", "sv-root");
                if mb {
                    a.attr("style", "margin-bottom:14px;");
                }
            });
            if let Some(arr) = val.as_array()
                && arr.len() > UI_PAGE_SIZE
            {
                let key = format!("health-{raw_slug}");
                let first_page = serde_json::Value::Array(arr[..UI_PAGE_SIZE].to_vec());
                h.elem("div", &[("data-paginate-container", &key)], |c| {
                    c.push_raw(&structured::render_structured_value(&first_page, 0));
                });
                push_pagination_bar(h, &key, arr.len(), UI_PAGE_SIZE, true);
                push_paginate_json_script(h, &key, "structured-items", val);
            } else {
                h.push_raw(&structured::render_structured_value(val, 0));
            }
            h.push_raw(&structured::raw_json_details_html(
                raw_slug,
                &json_pretty_bounded(val, "[]", MAX_SSR_JSON_PREVIEW_BYTES),
            ));
            h.close("div");
        });
    }
}
