//! Assertions (Pass / Fail) tab SSR renderer with Two-Tier Operator Faceted Taxonomy.

use std::collections::{BTreeMap, BTreeSet};

use hier_config_runtime::{
    CANONICAL_ASSERTION_PILLARS, CANONICAL_PERSONA_TAGS, CANONICAL_TECHNICAL_TAGS,
    canonicalize_category_and_tags, format_assertion_pillar_label, format_assertion_tag_label,
};

use crate::html::SafeHtml;
use crate::state::{AssertionFailureDiagnosis, AssertionItem, AssertionRule};

use super::{
    StudioPageData, push_empty_card, push_kpi_card, push_scan_progress, status_color, structured,
};

struct NormalizedRowMeta {
    pillar: String,
    pillar_label: String,
    tags: Vec<String>,
    tags_csv: String,
    search_blob: String,
}

fn normalize_item_meta(item: &AssertionItem) -> NormalizedRowMeta {
    let (pillar, mut tags) =
        canonicalize_category_and_tags(Some(&item.category), &item.name, &item.tags);
    let raw_cat_clean = item.category.trim().to_ascii_lowercase();
    if !raw_cat_clean.is_empty()
        && raw_cat_clean != pillar
        && !tags.iter().any(|t| t == &raw_cat_clean)
        && !matches!(raw_cat_clean.as_str(), "scenario" | "custom" | "audit")
    {
        let normalized_raw = raw_cat_clean.replace(['-', ' '], "_");
        if !tags.iter().any(|t| t == &normalized_raw) {
            tags.push(normalized_raw);
        }
    }
    let pillar_label = format_assertion_pillar_label(&pillar);
    let tags_csv = tags.join(",");
    let tag_labels: Vec<String> = tags.iter().map(|t| format_assertion_tag_label(t)).collect();
    let blame_dev = item
        .diagnosis
        .as_ref()
        .and_then(|d| d.blame.as_ref())
        .map_or("", |b| b.device.as_str());
    let search_blob = format!(
        "{} {} {} {} {} {} {}",
        item.name,
        pillar,
        pillar_label,
        tags_csv,
        tag_labels.join(" "),
        blame_dev,
        item.summary
    )
    .to_ascii_lowercase();
    NormalizedRowMeta {
        pillar,
        pillar_label,
        tags,
        tags_csv,
        search_blob,
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn push_assertions_section(out: &mut SafeHtml, data: &StudioPageData) {
    let Some(snap) = &data.active_snapshot else {
        push_empty_card(
            out,
            "Assertions (Pass / Fail)",
            "Load a snapshot, example, or JSON scenario to evaluate built-in, scenario, and custom audit assertions.",
            Some("assertions-view"),
        );
        return;
    };

    let total = data.assertions.len();
    let passed_cnt = data.assertions.iter().filter(|a| a.passed).count();
    let failed_cnt = total.saturating_sub(passed_cnt);
    let pass_rate = (passed_cnt * 100).checked_div(total).unwrap_or(100);

    let normalized_rows: Vec<NormalizedRowMeta> =
        data.assertions.iter().map(normalize_item_meta).collect();

    let mut pillar_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut tag_counts: BTreeMap<String, usize> = BTreeMap::new();
    for meta in &normalized_rows {
        if let Some(&(canon, _)) = CANONICAL_ASSERTION_PILLARS
            .iter()
            .find(|&&(s, _)| s == meta.pillar)
        {
            *pillar_counts.entry(canon).or_default() += 1;
        }
        let mut seen_for_row = BTreeSet::new();
        for t in &meta.tags {
            if seen_for_row.insert(t.as_str()) {
                *tag_counts.entry(t.clone()).or_default() += 1;
            }
        }
    }

    let is_large_lazy_fleet = snap.devices.len() > super::LARGE_FLEET_UI_THRESHOLD
        || data.fleet_health.as_ref().is_some_and(|h| {
            h.symmetry.get("mode").and_then(serde_json::Value::as_str) == Some("lazy_overview")
        })
        || data.assertions.iter().any(|a| {
            a.name == "fleet_inventory_discovered" || a.name == "attached_assertion_suite_ready"
        });

    out.elem(
        "div",
        &[
            ("data-testid", "assertions-view"),
            ("id", "assertions-view"),
            ("data-snapshot", &snap.id),
            (
                "data-lazy-fleet",
                if is_large_lazy_fleet { "true" } else { "false" },
            ),
        ],
        |root| {
            root.elem("div", &[("class", "grid-kpi"), ("data-testid", "assertions-kpi-grid")], |g| {
                push_kpi_card(g, "Total Assertions", &total.to_string(), "Built-in + scenario checks", Some("assert-kpi-total"), "");
                push_kpi_card(g, "Passed", &passed_cnt.to_string(), "Verified invariants", Some("assert-kpi-passed"), "color:var(--ok);");
                push_kpi_card(g, "Failed", &failed_cnt.to_string(), "Floated to top for triage", Some("assert-kpi-failed"), status_color(failed_cnt, "color:var(--err);"));
                push_kpi_card(g, "Pass Rate", &format!("{pass_rate}%"), "Snapshot compliance score", Some("assert-kpi-rate"), "color:var(--accent);");
            });

            root.elem(
                "div",
                &[
                    ("class", "card"),
                    ("id", "attached-suites-card"),
                    ("data-testid", "attached-suites-card"),
                    ("style", "display:none;"),
                ],
                |sc| {
                    sc.elem("div", &[("class", "card-header")], |hdr| {
                        hdr.elem("div", &[("style", "display:flex;align-items:center;gap:8px;flex-wrap:wrap;")], |l| {
                            l.text_elem("h3", &[], "Attached Assertion Suites (Policy-as-JSON)");
                            l.text_elem("span", &[("class", "pill pill-accent mono"), ("id", "attached-suites-count")], "0 suites");
                        });
                        hdr.elem("div", &[("style", "display:flex;align-items:center;gap:8px;flex-wrap:wrap;")], |r| {
                            r.void_elem(
                                "input",
                                &[
                                    ("type", "text"),
                                    ("id", "attached-suite-nodes"),
                                    ("class", "mono"),
                                    ("placeholder", "Optional node scope override (e.g. ^dc-prod-.*)"),
                                    ("style", "width:270px;"),
                                ],
                            );
                            r.text_elem(
                                "button",
                                &[
                                    ("type", "button"),
                                    ("class", "btn-sm"),
                                    ("id", "btn-run-all-suites"),
                                    ("data-testid", "run-all-suites-btn"),
                                ],
                                "▶ Run All Attached Suites",
                            );
                        });
                    });
                    sc.text_elem("div", &[("id", "attached-suites-list"), ("style", "display:flex;flex-wrap:wrap;gap:8px;")], "");
                    sc.text_elem("div", &[("id", "attached-suites-status"), ("class", "muted"), ("style", "font-size:12px;margin-top:8px;")], "");
                },
            );

            root.elem("div", &[("class", "card")], |card| {
                card.elem("div", &[("class", "card-header")], |hdr| {
                    hdr.elem("div", &[("style", "display:flex;align-items:center;gap:8px;flex-wrap:wrap;")], |l| {
                        l.text_elem("h2", &[], "Assertions Checklist (Pass / Fail)");
                        l.text_elem("span", &[("class", "pill"), ("id", "assertions-source-pill")], "Live + Built-In");
                    });
                    hdr.elem("div", &[("class", "assert-actions-cluster")], |r| {
                        r.void_elem(
                            "input",
                            &[
                                ("type", "search"),
                                ("id", "assertions-search-input"),
                                ("data-testid", "assertions-search-input"),
                                ("class", "assert-search-input"),
                                ("placeholder", "Filter assertions by name, device, tag..."),
                                ("aria-label", "Filter assertions by name, device, or tag"),
                            ],
                        );
                        r.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("class", "btn-sm"),
                                ("id", "assertions-rerun-btn"),
                                ("data-testid", "assertions-rerun-btn"),
                            ],
                            "↻ Re-run Assertions",
                        );
                        r.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("class", "btn-ghost btn-sm"),
                                ("id", "btn-scan-fleet-assertions"),
                                ("data-testid", "scan-fleet-assertions-btn"),
                                ("data-scan-kind", "assertions"),
                                ("title", "Run a bounded-RAM 64-device streaming scan across every device in this inventory"),
                            ],
                            "▶ Scan Full Fleet",
                        );
                        r.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("class", "btn-ghost btn-sm"),
                                ("id", "btn-cancel-assertions-scan"),
                                ("style", "display:none;"),
                            ],
                            "Cancel",
                        );
                    });
                });

                card.elem(
                    "div",
                    &[
                        ("class", "assert-faceted-bar"),
                        ("data-testid", "assertions-faceted-bar"),
                    ],
                    |fbar| {
                        // Row 1: Primary Canonical Pillars + All / Failed Only with live counts
                        fbar.elem(
                            "div",
                            &[
                                ("id", "assertions-filter-bar"),
                                ("data-testid", "assertions-filter-row-1"),
                                ("class", "assert-facet-row"),
                            ],
                            |row1| {
                                row1.text_elem(
                                    "button",
                                    &[
                                        ("type", "button"),
                                        ("class", "lens-pill active"),
                                        ("data-assert-filter", "all"),
                                    ],
                                    &format!("All ({total})"),
                                );
                                let fail_cls = if failed_cnt > 0 {
                                    "lens-pill facet-pill-fail"
                                } else {
                                    "lens-pill is-zero"
                                };
                                row1.text_elem(
                                    "button",
                                    &[
                                        ("type", "button"),
                                        ("class", fail_cls),
                                        ("data-assert-filter", "failed"),
                                    ],
                                    &format!("Failed Only ({failed_cnt})"),
                                );
                                for &(slug, label) in CANONICAL_ASSERTION_PILLARS {
                                    let cnt = pillar_counts.get(slug).copied().unwrap_or(0);
                                    let cls = if cnt == 0 {
                                        "lens-pill is-zero"
                                    } else {
                                        "lens-pill"
                                    };
                                    row1.text_elem(
                                        "button",
                                        &[
                                            ("type", "button"),
                                            ("class", cls),
                                            ("data-assert-filter", slug),
                                        ],
                                        &format!("{label} ({cnt})"),
                                    );
                                }
                            },
                        );

                        // Row 2: Persona & Technical Sub-Domain Tag Facets with live counts
                        fbar.elem(
                            "div",
                            &[
                                ("id", "assertions-tag-bar"),
                                ("data-testid", "assertions-filter-row-2"),
                                ("class", "assert-facet-row assert-facet-row-tags"),
                            ],
                            |row2| {
                                row2.elem(
                                    "div",
                                    &[
                                        ("id", "assertions-persona-facets"),
                                        ("data-testid", "assertions-persona-facets"),
                                        ("class", "assert-facet-group"),
                                    ],
                                    |pg| {
                                        pg.text_elem(
                                            "span",
                                            &[("class", "assert-facet-group-label")],
                                            "Personas",
                                        );
                                        for &(slug, label) in CANONICAL_PERSONA_TAGS {
                                            let cnt = tag_counts.get(slug).copied().unwrap_or(0);
                                            let cls = if cnt == 0 {
                                                "facet-tag-pill facet-persona-pill is-zero"
                                            } else {
                                                "facet-tag-pill facet-persona-pill"
                                            };
                                            pg.text_elem(
                                                "button",
                                                &[
                                                    ("type", "button"),
                                                    ("class", cls),
                                                    ("data-assert-tag", slug),
                                                ],
                                                &format!("{label} ({cnt})"),
                                            );
                                        }
                                    },
                                );

                                row2.text_elem(
                                    "span",
                                    &[("class", "assert-facet-sep"), ("aria-hidden", "true")],
                                    "",
                                );

                                row2.elem(
                                    "div",
                                    &[
                                        ("id", "assertions-domain-facets"),
                                        ("data-testid", "assertions-domain-facets"),
                                        ("class", "assert-facet-group"),
                                    ],
                                    |dg| {
                                        dg.text_elem(
                                            "span",
                                            &[("class", "assert-facet-group-label")],
                                            "Focus Tags",
                                        );
                                        let known_personas: BTreeSet<&str> = CANONICAL_PERSONA_TAGS
                                            .iter()
                                            .map(|&(s, _)| s)
                                            .collect();
                                        let mut rendered_tech = BTreeSet::new();
                                        for &(slug, label) in CANONICAL_TECHNICAL_TAGS {
                                            let cnt = tag_counts.get(slug).copied().unwrap_or(0);
                                            if cnt > 0 {
                                                rendered_tech.insert(slug);
                                                dg.text_elem(
                                                    "button",
                                                    &[
                                                        ("type", "button"),
                                                        ("class", "facet-tag-pill"),
                                                        ("data-assert-tag", slug),
                                                    ],
                                                    &format!("{label} ({cnt})"),
                                                );
                                            }
                                        }
                                        for (custom_slug, &cnt) in &tag_counts {
                                            if cnt > 0
                                                && !known_personas.contains(custom_slug.as_str())
                                                && !rendered_tech.contains(custom_slug.as_str())
                                            {
                                                let label = format_assertion_tag_label(custom_slug);
                                                dg.text_elem(
                                                    "button",
                                                    &[
                                                        ("type", "button"),
                                                        ("class", "facet-tag-pill"),
                                                        ("data-assert-tag", custom_slug),
                                                    ],
                                                    &format!("{label} ({cnt})"),
                                                );
                                            }
                                        }
                                    },
                                );
                            },
                        );
                    },
                );

                push_scan_progress(
                    card,
                    "assertions",
                    "margin-bottom:10px;",
                    "Starting full-fleet assertions scan...",
                );

                card.elem(
                    "div",
                    &[
                        ("id", "assertions-list"),
                        ("data-testid", "assertions-list"),
                        ("style", "display:flex;flex-direction:column;gap:8px;"),
                    ],
                    |list| {
                        for (item, meta) in data.assertions.iter().zip(normalized_rows.iter()) {
                            let row_cls = if item.passed { "assertion-row is-pass" } else { "assertion-row is-fail" };
                            let badge_cls = if item.passed { "pill pill-ok assertion-badge-pass" } else { "pill pill-err assertion-badge-fail" };
                            let badge_txt = if item.passed { "PASS" } else { "FAIL" };
                            let passed_attr = if item.passed { "true" } else { "false" };
                            let details_html = structured::render_json_or_text_details(&item.details, "witness");
                            list.elem(
                                "div",
                                &[
                                    ("class", row_cls),
                                    ("data-assert-cat", &meta.pillar),
                                    ("data-assert-tags", &meta.tags_csv),
                                    ("data-assert-passed", passed_attr),
                                    ("data-assert-search", &meta.search_blob),
                                ],
                                |row| {
                                    row.elem("div", &[("class", "assertion-row-head")], |head| {
                                        head.elem("div", &[("style", "display:flex;align-items:center;gap:8px;flex-wrap:wrap;")], |l| {
                                            l.text_elem("span", &[("class", badge_cls)], badge_txt);
                                            l.text_elem("strong", &[("style", "font-size:13.5px;")], &item.name);
                                            l.text_elem(
                                                "span",
                                                &[
                                                    ("class", "pill pill-accent assert-pillar-badge"),
                                                    ("data-pillar", &meta.pillar),
                                                ],
                                                &meta.pillar_label,
                                            );
                                            l.text_elem("span", &[("class", "pill")], &item.severity);
                                            for tag in &meta.tags {
                                                let tag_label = format_assertion_tag_label(tag);
                                                let chip_cls = if CANONICAL_PERSONA_TAGS.iter().any(|&(p, _)| p == tag) {
                                                    "assert-tag-chip is-persona"
                                                } else {
                                                    "assert-tag-chip"
                                                };
                                                l.text_elem(
                                                    "button",
                                                    &[
                                                        ("type", "button"),
                                                        ("class", chip_cls),
                                                        ("data-assert-tag-chip", tag),
                                                    ],
                                                    &tag_label,
                                                );
                                            }
                                        });
                                        head.text_elem("span", &[("class", "muted"), ("style", "font-size:12px;")], &item.summary);
                                    });
                                    if !item.passed
                                        && let Some(diag) = &item.diagnosis
                                    {
                                        push_failure_diagnosis(row, diag);
                                    }
                                    row.open_with("details", |a| {
                                        a.attr("class", "assertion-details");
                                        a.bool_attr("open", !item.passed);
                                    });
                                    row.text_elem("summary", &[("class", "muted"), ("style", "cursor:pointer;font-size:11.5px;margin-top:6px;")], "Rule Definition, Witness & Expected vs. Actual");
                                    row.elem("div", &[("class", "kv-grid"), ("style", "margin:8px 0;")], |kv| {
                                        kv.text_elem("span", &[("class", "kv-key")], "Expected");
                                        kv.text_elem("span", &[("class", "kv-val")], &item.expected);
                                        kv.text_elem("span", &[("class", "kv-key")], "Actual");
                                        kv.text_elem("span", &[("class", "kv-val")], &item.actual);
                                    });
                                    if let Some(rule) = &item.rule {
                                        push_assertion_rule_and_witness(row, rule);
                                    }
                                    row.elem("div", &[], |d| d.push_raw(&details_html));
                                    row.close("details");
                                },
                            );
                        }
                    },
                );
            });

            root.elem("div", &[("class", "card")], |card| {
                card.elem("div", &[("class", "card-header")], |hdr| {
                    hdr.text_elem("h3", &[], "Run Custom JSON Audit Policy");
                    hdr.text_elem("span", &[("class", "pill pill-purple")], "NetworkAuditSuite JSON");
                });
                card.elem("form", &[("id", "assertions-custom-form"), ("style", "display:flex;flex-direction:column;gap:8px;")], |f| {
                    f.text_elem(
                        "textarea",
                        &[
                            ("id", "assertions-custom-json"),
                            ("rows", "5"),
                            ("class", "mono"),
                            ("placeholder", r#"{"name": "custom-policy", "assertions": []}"#),
                        ],
                        "",
                    );
                    f.elem("div", &[("style", "display:flex;align-items:center;gap:10px;flex-wrap:wrap;")], |bar| {
                        bar.text_elem("button", &[("type", "submit"), ("class", "btn-sm"), ("id", "assertions-custom-run-btn")], "▶ Evaluate Custom Audit Policy");
                        bar.text_elem("span", &[("id", "assertions-custom-status"), ("class", "muted"), ("style", "font-size:12px;")], "");
                    });
                });
            });
        },
    );
}

fn format_compact_json_val(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "—".to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(arr) => {
            if arr
                .iter()
                .all(|x| x.is_string() || x.is_number() || x.is_boolean())
            {
                arr.iter()
                    .map(format_compact_json_val)
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                serde_json::to_string(v).unwrap_or_default()
            }
        }
        serde_json::Value::Object(_) => serde_json::to_string(v).unwrap_or_default(),
    }
}

fn rule_kind_label(kind: &str) -> &'static str {
    match kind {
        "scenario_check" => "Scenario Check",
        "audit_suite" => "Audit Suite",
        "custom_suite" => "Custom Audit",
        "attached_suite" => "Attached Suite",
        "builtin" => "Built-In",
        _ => "Rule",
    }
}

#[allow(clippy::too_many_lines)]
fn push_assertion_rule_and_witness(out: &mut SafeHtml, rule: &AssertionRule) {
    out.elem(
        "div",
        &[
            ("class", "assert-rule-box"),
            ("data-testid", "assertion-rule-box"),
        ],
        |box_el| {
            box_el.elem("div", &[("class", "assert-rule-head")], |hdr| {
                hdr.elem(
                    "div",
                    &[(
                        "style",
                        "display:flex;align-items:center;gap:6px;flex-wrap:wrap;",
                    )],
                    |left| {
                        left.text_elem("span", &[("class", "pill")], rule_kind_label(&rule.kind));
                        left.text_elem(
                            "span",
                            &[("class", "pill pill-accent mono")],
                            &rule.question,
                        );
                        if rule.target_nodes.is_empty() {
                            left.text_elem(
                                "span",
                                &[("class", "muted"), ("style", "font-size:11.5px;")],
                                "Scope: fleet-wide",
                            );
                        } else {
                            left.text_elem(
                                "span",
                                &[("class", "muted"), ("style", "font-size:11.5px;")],
                                "Scope:",
                            );
                            for dev in rule.target_nodes.iter().take(6) {
                                left.text_elem(
                                    "button",
                                    &[
                                        ("type", "button"),
                                        ("class", "drill-chip mono"),
                                        ("data-drill-kind", "device"),
                                        ("data-drill-name", dev),
                                        ("data-drill-device", dev),
                                    ],
                                    dev,
                                );
                            }
                            if rule.target_nodes.len() > 6 {
                                left.text_elem(
                                    "span",
                                    &[("class", "muted"), ("style", "font-size:11px;")],
                                    &format!("+{} more", rule.target_nodes.len() - 6),
                                );
                            }
                        }
                    },
                );
                if rule.kind != "audit_suite" && rule.kind != "custom_suite" {
                    let wb_payload = serde_json::json!({
                        "question": rule.question,
                        "nodes": rule.target_nodes,
                        "params": rule.params,
                    })
                    .to_string();
                    hdr.text_elem(
                        "button",
                        &[
                            ("type", "button"),
                            ("class", "btn-ghost btn-sm"),
                            ("data-open-workbench", &wb_payload),
                        ],
                        "▶ Open in Workbench",
                    );
                }
            });

            let mut param_pairs: Vec<(String, String)> = Vec::new();
            if let Some(obj) = rule.params.as_object() {
                for (k, v) in obj {
                    if matches!(
                        k.as_str(),
                        "name" | "category" | "severity" | "tags" | "description"
                    ) || v.is_null()
                    {
                        continue;
                    }
                    param_pairs.push((k.clone(), format_compact_json_val(v)));
                }
            }
            let has_expect = !rule.expect.is_null()
                && !rule
                    .expect
                    .as_object()
                    .is_some_and(serde_json::Map::is_empty);
            if !param_pairs.is_empty() || has_expect {
                box_el.elem(
                    "div",
                    &[("class", "kv-grid"), ("style", "margin-top:6px;")],
                    |kv| {
                        for (k, v) in &param_pairs {
                            kv.text_elem("span", &[("class", "kv-key mono")], k);
                            kv.text_elem("span", &[("class", "kv-val mono")], v);
                        }
                        if has_expect {
                            kv.text_elem("span", &[("class", "kv-key")], "Expect Predicate");
                            kv.text_elem(
                                "span",
                                &[("class", "kv-val mono")],
                                &format_compact_json_val(&rule.expect),
                            );
                        }
                    },
                );
            }

            if !rule.sample_rows.is_empty() {
                let mut cols: BTreeSet<&str> = BTreeSet::new();
                for row in rule.sample_rows.iter().take(5) {
                    for k in row.keys() {
                        cols.insert(k.as_str());
                    }
                }
                let col_list: Vec<&str> = cols.into_iter().take(8).collect();
                let shown = rule.sample_rows.len().min(5);
                let total = rule.total_rows.max(shown);
                box_el.text_elem(
                    "div",
                    &[("class", "assert-witness-caption")],
                    &format!("Observed Witness Rows (showing {shown} of {total})"),
                );
                box_el.elem("div", &[("style", "overflow-x:auto;")], |wrap| {
                    wrap.elem(
                        "table",
                        &[
                            ("class", "data-table assert-witness-table"),
                            ("data-testid", "assertion-witness-table"),
                        ],
                        |tbl| {
                            tbl.elem("thead", &[], |th| {
                                th.elem("tr", &[], |tr| {
                                    for c in &col_list {
                                        tr.text_elem("th", &[("class", "mono")], c);
                                    }
                                });
                            });
                            tbl.elem("tbody", &[], |tb| {
                                for r in rule.sample_rows.iter().take(5) {
                                    tb.elem("tr", &[], |tr| {
                                        for c in &col_list {
                                            let val = r.get(*c).map_or_else(
                                                || "—".to_string(),
                                                format_compact_json_val,
                                            );
                                            tr.text_elem("td", &[("class", "mono")], &val);
                                        }
                                    });
                                }
                            });
                        },
                    );
                });
            }
        },
    );
}

fn format_blame_location(b: &crate::state::AssertionBlame) -> String {
    use std::fmt::Write as _;
    let mut loc = format!("📍 {}", b.device);
    if let Some(iface) = &b.interface {
        let _ = write!(loc, " [{iface}]");
    }
    if let Some(vrf) = &b.vrf {
        let _ = write!(loc, " · VRF {vrf}");
    }
    if let Some(rn) = &b.rule_name {
        let _ = write!(loc, " · {rn}");
    }
    if let Some(seq) = &b.rule_seq {
        let _ = write!(loc, " seq {seq}");
    }
    if let Some(ln) = b.line {
        let _ = write!(loc, " :L{ln}");
    }
    loc
}

fn format_witness_summary(w: &crate::state::AssertionWitness) -> String {
    let proto_part = w.protocol.as_deref().map_or_else(String::new, |p| {
        let upper = p.to_ascii_uppercase();
        match w.dst_port {
            Some(port) => format!(" ({upper}/{port})"),
            None => format!(" ({upper})"),
        }
    });
    let vrf_part = w
        .vrf
        .as_deref()
        .map_or_else(String::new, |v| format!(" · VRF {v}"));
    let src_prefix = w
        .src_node
        .as_deref()
        .map_or_else(String::new, |n| format!("{n} "));
    format!(
        "Witness: {src_prefix}{} → {}{proto_part}{vrf_part}",
        w.src_ip.as_deref().unwrap_or("?"),
        w.dst_ip.as_deref().unwrap_or("?"),
    )
}

fn push_failure_diagnosis(out: &mut SafeHtml, diag: &AssertionFailureDiagnosis) {
    out.elem(
        "div",
        &[
            ("class", "assertion-diagnosis-box"),
            ("data-testid", "assertion-diagnosis-card"),
        ],
        |dbox| {
            dbox.elem(
                "div",
                &[(
                    "style",
                    "display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;",
                )],
                |top| {
                    top.elem(
                        "div",
                        &[("style", "display:flex;align-items:center;gap:6px;flex-wrap:wrap;")],
                        |left| {
                            left.text_elem(
                                "span",
                                &[
                                    ("class", "pill pill-err mono"),
                                    ("data-testid", "assertion-failure-kind"),
                                    ("style", "font-weight:700;"),
                                ],
                                &diag.failure_kind,
                            );
                            if let Some(b) = &diag.blame {
                                let kind = if b.rule_name.is_some() { "acl" } else { "device" };
                                let target_name = b.rule_name.as_deref().unwrap_or(&b.device);
                                let loc = format_blame_location(b);
                                left.text_elem(
                                    "button",
                                    &[
                                        ("type", "button"),
                                        ("class", "drill-chip mono"),
                                        ("data-drill-kind", kind),
                                        ("data-drill-name", target_name),
                                        ("data-drill-device", &b.device),
                                        ("data-provenance-device", &b.device),
                                    ],
                                    &loc,
                                );
                            }
                        },
                    );
                    if let Some(w) = &diag.witness
                        && let Ok(wit_json) = serde_json::to_string(w)
                    {
                        top.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("class", "btn btn-sm"),
                                ("data-testid", "replay-witness-canvas-btn"),
                                ("data-replay-witness", &wit_json),
                            ],
                            "▶ Replay on Topology Canvas",
                        );
                    }
                },
            );

            if let Some(z) = &diag.zero_row_stage {
                dbox.elem(
                    "div",
                    &[
                        ("class", "status-banner is-warn"),
                        ("data-testid", "zero-row-disambiguation"),
                        ("style", "margin:6px 0;"),
                    ],
                    |zb| {
                        zb.elem(
                            "div",
                            &[("style", "display:flex;align-items:center;gap:6px;flex-wrap:wrap;")],
                            |zr| {
                                zr.text_elem("span", &[("class", "pill pill-warn mono")], &z.stage);
                                zr.text_elem("span", &[], &z.explanation);
                            },
                        );
                    },
                );
            }

            if let Some(w) = &diag.witness {
                let wit_txt = format_witness_summary(w);
                dbox.text_elem(
                    "div",
                    &[
                        ("class", "mono muted"),
                        ("style", "font-size:11.5px;margin-top:4px;"),
                    ],
                    &wit_txt,
                );
            }

            if !diag.citations.is_empty() {
                push_diagnosis_citations(dbox, &diag.citations);
            }
        },
    );
}

fn push_diagnosis_citations(out: &mut SafeHtml, citations: &[crate::state::ConfigCitation]) {
    out.elem(
        "div",
        &[
            ("class", "citation-badges"),
            ("data-testid", "diagnosis-citations"),
            (
                "style",
                "display:flex;flex-direction:column;gap:4px;margin-top:6px;",
            ),
        ],
        |cbox| {
            for cit in citations {
                let badge = cit.format_location();
                let line_str = cit.line_start.to_string();
                cbox.elem("details", &[("class", "citation-item")], |det| {
                    det.text_elem(
                        "summary",
                        &[
                            ("class", "drill-chip mono"),
                            ("data-testid", "citation-badge"),
                            ("data-provenance-device", &cit.device),
                            ("data-provenance-line", &line_str),
                            ("style", "cursor:pointer;display:inline-block;"),
                        ],
                        &badge,
                    );
                    det.text_elem(
                        "pre",
                        &[
                            ("class", "mono"),
                            ("data-testid", "citation-stanza"),
                            (
                                "style",
                                "margin:4px 0 0;padding:6px 8px;font-size:11.5px;overflow-x:auto;border-radius:4px;background:var(--bg-subtle, rgba(0,0,0,0.06));",
                            ),
                        ],
                        &cit.stanza,
                    );
                });
            }
        },
    );
}
