//! 3-Pane Provenance Explorer tab SSR renderer.

use std::collections::BTreeMap;

use hier_config_runtime::assertions::ConfigCitationDto;

use crate::html::SafeHtml;
use crate::state::{NEUTRAL_DOMAINS, StudioQuery};

use super::{
    MAX_SSR_CLI_LINES, StudioPageData, UI_PAGE_SIZE, format_count, json_pretty, paginate_devices,
    push_empty_card, structured, verdict_pill_class,
};

const MAX_PROVENANCE_CHIPS: usize = 24;

const PROVENANCE_INLINE_CSS: &str = "\
.provenance-bar{margin-top:10px;padding:8px 10px;border:1px solid var(--border,#2c3444);border-radius:8px;background:var(--surface-2,rgba(148,163,184,.06));}\
.provenance-hdr{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;}\
.provenance-title{font-size:11.5px;font-weight:600;color:var(--muted,#94a3b8);letter-spacing:.02em;text-transform:uppercase;}\
.provenance-indicator{font-size:11.5px;font-family:var(--mono,ui-monospace,monospace);color:var(--accent,#38bdf8);}\
.provenance-chips{display:flex;flex-wrap:wrap;gap:6px;}\
.cite-chip{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:999px;border:1px solid var(--border,#334155);background:var(--surface-1,rgba(15,23,42,.35));color:var(--text,#e2e8f0);font-size:11.5px;font-family:var(--mono,ui-monospace,monospace);cursor:pointer;transition:background .15s,border-color .15s,color .15s;}\
.cite-chip:hover,.cite-chip-active{border-color:var(--accent,#38bdf8);background:rgba(56,189,248,.18);color:var(--accent,#38bdf8);}\
.cli-line[data-cli-line]{cursor:pointer;}\
.cli-line-cited{background:rgba(56,189,248,.22)!important;border-left:3px solid var(--accent,#38bdf8);padding-left:5px;border-radius:2px;}";

fn format_line_span(start: usize, end: usize) -> String {
    if start == end {
        format!("L{start}")
    } else {
        format!("L{start}–L{end}")
    }
}

fn collect_domain_chips<'a>(
    citations: &'a BTreeMap<String, Vec<ConfigCitationDto>>,
    domain: &'a str,
) -> Vec<(&'a str, &'a ConfigCitationDto)> {
    let prefix = format!("{domain}:");
    let mut chips: Vec<(&'a str, &'a ConfigCitationDto)> = Vec::new();
    for (key, list) in citations {
        if key.starts_with(&prefix) {
            for cit in list {
                chips.push((key.as_str(), cit));
                if chips.len() >= MAX_PROVENANCE_CHIPS {
                    return chips;
                }
            }
        }
    }
    if chips.is_empty()
        && let Some(list) = citations.get(domain)
    {
        for cit in list.iter().take(MAX_PROVENANCE_CHIPS) {
            chips.push((domain, cit));
        }
    }
    chips
}

fn push_provenance_bar(
    out: &mut SafeHtml,
    citations: Option<&BTreeMap<String, Vec<ConfigCitationDto>>>,
    active_domain: &str,
) {
    if active_domain == "rib_fib" || active_domain == "inferred_state" {
        return;
    }
    let chips = citations.map_or_default(|c| collect_domain_chips(c, active_domain));

    out.elem(
        "div",
        &[
            ("class", "provenance-bar"),
            ("id", "explorer-provenance-bar"),
            ("data-testid", "explorer-provenance-bar"),
            ("data-provenance-domain", active_domain),
        ],
        |bar| {
            bar.elem("div", &[("class", "provenance-hdr")], |hdr| {
                hdr.text_elem(
                    "span",
                    &[("class", "provenance-title")],
                    "Source Config Provenance",
                );
                hdr.text_elem(
                    "span",
                    &[
                        ("id", "provenance-indicator"),
                        ("class", "provenance-indicator"),
                        ("aria-live", "polite"),
                    ],
                    "",
                );
            });
            if chips.is_empty() {
                bar.text_elem(
                    "div",
                    &[("class", "muted"), ("style", "font-size:11.5px;")],
                    &format!("No source CLI line spans mapped for '{active_domain}'."),
                );
            } else {
                bar.elem("div", &[("class", "provenance-chips")], |wrap| {
                    for (label, cit) in chips {
                        let start_s = cit.line_start.to_string();
                        let end_s = cit.line_end.to_string();
                        let span_s = format_line_span(cit.line_start, cit.line_end);
                        let text = format!("{label} · {span_s}");
                        wrap.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("class", "cite-chip"),
                                ("data-cite-start", &start_s),
                                ("data-cite-end", &end_s),
                                ("data-cite-label", label),
                                ("title", &format!("Jump to {span_s} in Source CLI")),
                            ],
                            &text,
                        );
                    }
                });
            }
        },
    );
}

fn push_cli_line(out: &mut SafeHtml, idx: usize, line: &str) {
    let line_num = idx + 1;
    let line_num_s = line_num.to_string();
    let line_id = format!("cli-line-{line_num}");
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
    out.elem(
        "div",
        &[
            ("class", "cli-line"),
            ("id", &line_id),
            ("data-cli-line", &line_num_s),
        ],
        |row| {
            row.text_elem("span", &[("class", "cli-ln")], &line_num_s);
            row.open_with("span", |a| {
                if !cls.is_empty() {
                    a.attr("class", cls);
                }
            });
            row.push_text(line);
            if has_secret {
                row.text_elem(
                    "span",
                    &[("class", "secret-badge"), ("style", "margin-left:6px;")],
                    "🔒 REDACTED",
                );
            }
            row.close("span");
        },
    );
}

#[allow(clippy::too_many_lines)]
pub(super) fn push_explorer_section(out: &mut SafeHtml, data: &StudioPageData) {
    let Some(snap) = &data.active_snapshot else {
        push_empty_card(
            out,
            "3-Pane Provenance Explorer",
            "Load a snapshot, example, or JSON scenario to inspect its 3-Ring model.",
            None,
        );
        return;
    };

    let dm = data.device_model.as_ref();
    let active_domain = data.query.active_domain().to_string();
    let active_device = dm
        .map(|m| m.device.clone())
        .or_else(|| snap.devices.first().cloned())
        .unwrap_or_default();
    let snap_id = snap.id.clone();

    let active_domain_val = dm.and_then(|m| m.neutral.get(&active_domain));
    let active_domain_empty =
        dm.is_none_or(|m| structured::domain_item_count(&m.neutral, &active_domain) == 0);
    let domain_json = active_domain_val.map_or_else(
        || format!("{{ /* no '{active_domain}' configuration on {active_device} */ }}"),
        |val| json_pretty(val, "{}"),
    );
    let active_domain_ssr_html = dm.filter(|_| !active_domain_empty).map_or_default(|m| {
        structured::render_neutral_domain_ssr(&m.neutral, &active_domain, &active_device)
    });
    let dormant_ssr_html = dm.map_or_else(String::new, |m| {
        structured::render_dormant_structures_ssr(&m.neutral, &active_device)
    });
    let vendor_ext_html = dm.and_then(|m| m.vendor_ext.as_ref()).map_or_else(
        || "<div class=\"muted\" style=\"font-size:12px;\">None</div>".to_string(),
        |v| {
            format!(
                "<div class=\"sv-root\">{}</div>{}",
                structured::render_structured_value(v, 0),
                structured::raw_json_details_html("vendor_ext", &json_pretty(v, "None"))
            )
        },
    );
    let cli_lines = dm.map_or(&[][..], |m| m.source_cli_lines.as_slice());
    let residual_lines = dm.map_or(&[][..], |m| m.residual_lines.as_slice());
    let residual_count = residual_lines.len();
    let residual_text = if residual_lines.is_empty() {
        "(zero unmodeled residual lines — 100% modeled)".to_string()
    } else {
        residual_lines.join("\n")
    };
    let verdict = dm.map_or("proven", |m| m.epistemic_verdict.as_str());
    let verdict_cls = verdict_pill_class(verdict);
    let translated_text = data.translation.as_ref().map(|t| {
        format!(
            "! Translated to {}\n{}",
            t.target_platform,
            t.rendered_lines.join("\n")
        )
    });

    let current_page = data.query.page.unwrap_or(1).max(1);
    let device_q = data.query.device_q.as_deref().unwrap_or("");
    let (mut devices, total_matched, total_pages) =
        paginate_devices(&snap.devices, data.query.device_q.as_deref(), current_page);
    if !active_device.is_empty() && !devices.contains(&active_device) {
        devices.insert(0, active_device.clone());
    }

    // Device Picker Bar
    out.elem("div", &[("class", "card")], |card| {
        card.elem(
            "form",
            &[
                ("method", "get"),
                ("action", "/"),
                (
                    "style",
                    "display:flex;gap:8px;align-items:center;flex-wrap:wrap;",
                ),
            ],
            |f| {
                f.hidden_input("snapshot", &snap_id);
                f.hidden_input("tab", "explorer");
                f.void_elem(
                    "input",
                    &[
                        ("type", "hidden"),
                        ("name", "domain"),
                        ("id", "explorer-domain-input"),
                        ("value", &active_domain),
                    ],
                );
                if snap.devices.len() > UI_PAGE_SIZE {
                    f.void_elem(
                        "input",
                        &[
                            ("type", "text"),
                            ("name", "device_q"),
                            ("value", device_q),
                            ("placeholder", "Filter devices..."),
                            ("style", "width:160px;"),
                        ],
                    );
                }
                f.text_elem("label", &[("class", "muted")], "Device");
                f.elem("select", &[("name", "device")], |sel| {
                    for dev in &devices {
                        sel.option_selected(dev, *dev == active_device, dev);
                    }
                });
                if total_pages > 1 {
                    f.text_elem(
                        "span",
                        &[("class", "pill mono")],
                        &format!(
                            "Page {current_page}/{total_pages} ({} devs)",
                            format_count(total_matched)
                        ),
                    );
                }
                f.text_elem("label", &[("class", "muted")], "Translate to");
                f.elem("select", &[("name", "translate_to")], |sel| {
                    for (val, label) in [
                        ("", "-- none --"),
                        ("ARISTA_EOS", "Arista EOS"),
                        ("CISCO_IOS", "Cisco IOS"),
                        ("CISCO_NXOS", "Cisco NX-OS"),
                        ("CISCO_XR", "Cisco IOS-XR"),
                        ("JUNIPER_JUNOS", "Juniper Junos"),
                        ("VYOS", "VyOS"),
                    ] {
                        sel.text_elem("option", &[("value", val)], label);
                    }
                });
                f.text_elem(
                    "button",
                    &[("type", "submit"), ("class", "btn-sm")],
                    "Inspect",
                );
                f.text_elem(
                    "span",
                    &[("class", verdict_cls)],
                    &format!("Epistemic: {verdict}"),
                );
                f.text_elem(
                    "span",
                    &[("class", "pill mono")],
                    &format!("Residuals: {residual_count}"),
                );
            },
        );
    });

    // Scoped Provenance Chip & Line Highlight Styles
    out.elem("style", &[], |s| s.push_raw(PROVENANCE_INLINE_CSS));

    // 3-Pane Explorer Grid
    out.elem(
        "div",
        &[
            ("class", "grid-3-explorer resizable-split-3"),
            ("id", "explorer-split-grid"),
            ("data-split-key", "explorer_cols"),
            ("data-split-default", "1.2fr 1.15fr 0.9fr"),
        ],
        |grid| {
            // Pane 1: NeutralConfig
            grid.elem("div", &[("class", "card"), ("data-testid", "neutral-model-explorer")], |p1| {
                p1.elem("div", &[("class", "card-header")], |hdr| {
                    hdr.text_elem("h3", &[], "1. NeutralConfig (10 Domains)");
                    hdr.text_elem("span", &[("class", "secret-badge")], "🔒 Redacted");
                });
                p1.elem(
                    "div",
                    &[
                        ("class", "nm-tabs"),
                        ("id", "explorer-domain-tabs"),
                        ("role", "tablist"),
                        ("aria-label", "NeutralConfig Domains"),
                    ],
                    |tabs| {
                        for &(slug, label) in NEUTRAL_DOMAINS {
                            let count = dm.map_or(0, |m| structured::domain_item_count(&m.neutral, slug));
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
                            tabs.elem(
                                "a",
                                &[
                                    ("href", &href),
                                    ("class", cls),
                                    ("data-domain-tab", slug),
                                    ("role", "tab"),
                                    ("aria-selected", if is_act { "true" } else { "false" }),
                                ],
                                |a| {
                                    a.text_elem("span", &[], label);
                                    a.text_elem("span", &[("class", count_cls), ("style", "padding:1px 6px;font-size:10.5px;")], &count.to_string());
                                },
                            );
                        }
                        let rib_q = StudioQuery {
                            snapshot: Some(snap_id.clone()),
                            tab: Some("explorer".to_string()),
                            device: Some(active_device.clone()),
                            domain: Some("rib_fib".to_string()),
                            ..StudioQuery::default()
                        };
                        let rib_href = format!("/?{}", rib_q.to_query_string());
                        let rib_act = active_domain == "rib_fib";
                        tabs.elem(
                            "a",
                            &[
                                ("href", &rib_href),
                                ("class", if rib_act { "nm-tab active" } else { "nm-tab" }),
                                ("data-domain-tab", "rib_fib"),
                                ("role", "tab"),
                                ("aria-selected", if rib_act { "true" } else { "false" }),
                            ],
                            |a| {
                                a.text_elem("span", &[], "RIB / FIB");
                                a.text_elem("span", &[("class", "pill pill-ok mono"), ("style", "padding:1px 6px;font-size:10.5px;")], "Live");
                            },
                        );
                        let inf_q = StudioQuery {
                            snapshot: Some(snap_id.clone()),
                            tab: Some("explorer".to_string()),
                            device: Some(active_device.clone()),
                            domain: Some("inferred_state".to_string()),
                            ..StudioQuery::default()
                        };
                        let inf_href = format!("/?{}", inf_q.to_query_string());
                        let inf_act = active_domain == "inferred_state";
                        tabs.elem(
                            "a",
                            &[
                                ("href", &inf_href),
                                ("class", if inf_act { "nm-tab active" } else { "nm-tab" }),
                                ("data-domain-tab", "inferred_state"),
                                ("role", "tab"),
                                ("aria-selected", if inf_act { "true" } else { "false" }),
                            ],
                            |a| {
                                a.text_elem("span", &[], "Inferred State");
                                a.text_elem("span", &[("class", "pill pill-accent mono"), ("style", "padding:1px 6px;font-size:10.5px;")], "Live");
                            },
                        );
                    },
                );

                push_provenance_bar(
                    p1,
                    dm.map(|m| &m.section_citations),
                    &active_domain,
                );

                p1.elem(
                    "div",
                    &[
                        ("id", "explorer-neutral-host"),
                        ("data-active-domain", &active_domain),
                        ("style", "margin-top:12px;"),
                    ],
                    |host| {
                        if active_domain == "rib_fib" {
                            host.elem("div", &[("class", "nm-empty"), ("data-testid", "rib-fib-ssr-placeholder")], |el| {
                                el.push_text(&format!("Loading converged RIB / FIB for {active_device} on demand…"));
                            });
                        } else if active_domain == "inferred_state" {
                            host.elem("div", &[("class", "nm-empty"), ("data-testid", "inferred-state-ssr-placeholder")], |el| {
                                el.push_text(&format!("Loading inferred control-plane & topology state for {active_device} on demand…"));
                            });
                        } else if active_domain_empty {
                            host.text_elem(
                                "div",
                                &[("class", "nm-empty")],
                                &format!("No '{active_domain}' configuration modeled on {active_device}."),
                            );
                        } else {
                            host.elem("div", &[("class", "sv-root")], |sv| sv.push_raw(&active_domain_ssr_html));
                        }
                    },
                );

                if !dormant_ssr_html.is_empty() {
                    p1.elem("div", &[("style", "margin-top:10px;")], |d| d.push_raw(&dormant_ssr_html));
                }

                p1.elem("details", &[("style", "margin-top:12px;"), ("id", "explorer-raw-json-details")], |det| {
                    det.text_elem(
                        "summary",
                        &[
                            ("class", "muted"),
                            ("style", "cursor:pointer;margin-bottom:6px;font-weight:600;"),
                            ("id", "explorer-raw-json-summary"),
                        ],
                        &format!("Raw JSON: {active_domain}"),
                    );
                    det.text_elem("pre", &[("id", "explorer-raw-json-pre"), ("style", "max-height:320px;")], &domain_json);
                });
                p1.elem("details", &[("style", "margin-top:10px;")], |det| {
                    det.text_elem("summary", &[("class", "muted"), ("style", "cursor:pointer;margin-bottom:6px;font-weight:600;")], "Ring 2 VendorExtension (Redacted)");
                    det.elem("div", &[("style", "margin-top:6px;")], |d| d.push_raw(&vendor_ext_html));
                });
            });

            grid.text_elem(
                "div",
                &[
                    ("class", "panel-resize-handle panel-resize-col"),
                    ("data-testid", "explorer-resize-1"),
                    ("data-resize-grid", "explorer-split-grid"),
                    ("data-resize-col", "0"),
                    ("title", "Drag to resize panes · Double-click to reset"),
                ],
                "",
            );

            // Pane 2: Source HConfig CLI
            grid.elem("div", &[("class", "card")], |p2| {
                p2.elem("div", &[("class", "card-header")], |hdr| {
                    hdr.text_elem("h3", &[], "2. Source HConfig CLI");
                    hdr.elem("div", &[("style", "display:flex;gap:6px;align-items:center;")], |r| {
                        r.void_elem("input", &[("type", "text"), ("id", "cli-search-input"), ("placeholder", "Filter CLI..."), ("style", "width:140px;")]);
                        r.text_elem("button", &[("type", "button"), ("class", "btn-ghost btn-sm"), ("data-copy-target", "cli-raw-block")], "Copy");
                    });
                });
                p2.elem("pre", &[("class", "cli-viewer"), ("id", "cli-raw-block")], |pre| {
                    let total_cli = cli_lines.len();
                    for (i, l) in cli_lines.iter().take(MAX_SSR_CLI_LINES).enumerate() {
                        push_cli_line(pre, i, l);
                    }
                    if total_cli > MAX_SSR_CLI_LINES {
                        pre.text_elem(
                            "div",
                            &[("class", "cli-line muted")],
                            &format!("… {} additional CLI line(s) truncated in SSR view", total_cli - MAX_SSR_CLI_LINES),
                        );
                    }
                });
            });

            grid.text_elem(
                "div",
                &[
                    ("class", "panel-resize-handle panel-resize-col"),
                    ("data-testid", "explorer-resize-2"),
                    ("data-resize-grid", "explorer-split-grid"),
                    ("data-resize-col", "1"),
                    ("title", "Drag to resize panes · Double-click to reset"),
                ],
                "",
            );

            // Pane 3: ResidualConfig & Cross-Vendor Translation
            grid.elem("div", &[("class", "card")], |p3| {
                p3.elem("div", &[("class", "card-header")], |hdr| {
                    hdr.text_elem("h3", &[], "3. ResidualConfig & UnknownsLedger");
                    hdr.text_elem(
                        "span",
                        &[("class", if residual_count == 0 { "pill pill-ok" } else { "pill pill-warn" })],
                        &format!("{residual_count} lines"),
                    );
                });
                p3.text_elem("pre", &[("style", "max-height:260px;")], &residual_text);
                if let Some(txt) = translated_text {
                    p3.elem("div", &[("style", "margin-top:14px;")], |tr| {
                        tr.elem("div", &[("class", "card-header")], |hdr| {
                            hdr.text_elem("h3", &[], "Cross-Vendor translate_to() Preview");
                            hdr.text_elem("button", &[("type", "button"), ("class", "btn-ghost btn-sm"), ("data-copy-target", "translated-cli-block")], "Copy");
                        });
                        tr.text_elem("pre", &[("id", "translated-cli-block"), ("style", "max-height:280px;")], &txt);
                    });
                }
            });
        },
    );
}
