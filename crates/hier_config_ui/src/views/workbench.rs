//! Schema-Driven Question Workbench tab SSR renderer.

use hier_config_runtime::SUPPORTED_QUESTIONS;
use hier_config_server::QuestionResponse;

use crate::html::{SafeHtml, escape_html};
use crate::state::{StudioQuery, url_encode};

use super::{
    StudioPageData, UI_PAGE_SIZE, extract_table_raw, paginate_devices, push_empty_card,
    push_paginate_json_script, push_pagination_bar, structured, topology, verdict_pill_class,
};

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
        value_filter: "192.0.2.123",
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

fn extract_answer_table_values(
    resp: Option<&QuestionResponse>,
) -> (Vec<String>, Vec<Vec<serde_json::Value>>, usize, String) {
    let Some(r) = resp else {
        return (Vec::new(), Vec::new(), 0, "proven".to_string());
    };
    let (cols, rows, total_rows) = extract_table_raw(&r.table, None);
    (cols, rows, total_rows, r.epistemic_verdict.clone())
}

#[allow(clippy::too_many_lines)]
pub(super) fn push_workbench_section(out: &mut SafeHtml, data: &StudioPageData) {
    let Some(snap) = &data.active_snapshot else {
        push_empty_card(
            out,
            "Schema-Driven Question Workbench",
            "Load a snapshot, example, or JSON scenario to run verification questions.",
            None,
        );
        return;
    };

    let snap_id = snap.id.clone();
    let active_q = data.query.question.as_deref().unwrap_or("routes");
    let is_nq = active_q.eq_ignore_ascii_case("neutral_query");
    let node_filter = data.query.node_filter.as_deref().unwrap_or("");
    let nq_path = data.query.path.as_deref().unwrap_or("");
    let nq_filter = data.query.value_filter.as_deref().unwrap_or("");
    let nq_distinct = data.query.distinct.unwrap_or(false);
    let (devices, _, _) = paginate_devices(
        &snap.devices,
        data.query.device_q.as_deref(),
        data.query.page.unwrap_or(1).max(1),
    );
    let presets = &snap.preset_queries;

    let rust_snippet = if is_nq {
        let mut params = serde_json::Map::new();
        params.insert(
            "path".to_string(),
            serde_json::Value::String(nq_path.to_string()),
        );
        if !nq_filter.trim().is_empty() {
            params.insert(
                "value_filter".to_string(),
                serde_json::Value::String(nq_filter.to_string()),
            );
        }
        if nq_distinct {
            params.insert("distinct".to_string(), serde_json::Value::Bool(true));
        }
        let payload = serde_json::json!({
            "question": "neutral_query",
            "nodes": if node_filter.trim().is_empty() { Vec::<&str>::new() } else { vec![node_filter] },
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
        url_encode(active_q),
        url_encode(node_filter)
    );
    if is_nq {
        use std::fmt::Write as _;
        let _ = write!(
            csv_href,
            "&path={}&value_filter={}&distinct={}",
            url_encode(nq_path),
            url_encode(nq_filter),
            nq_distinct
        );
    }

    let (columns, rows, total_rows, verdict_str) =
        extract_answer_table_values(data.question_result.as_ref());
    let verdict_cls = verdict_pill_class(&verdict_str);

    // Unified Reachability & Session Studio Composer Card
    topology::push_reachability_studio_host(
        out,
        "wb-reachability-studio-host",
        data.query.reach_mode.as_deref().unwrap_or("symbolic"),
        data.query.reach_src.as_deref().unwrap_or(""),
        data.query.reach_dst.as_deref().unwrap_or(""),
    );

    // Query Form Card
    out.elem("div", &[("class", "card")], |card| {
        card.elem("div", &[("class", "card-header")], |hdr| {
            hdr.text_elem("h2", &[], "Schema-Driven Question Workbench");
            hdr.text_elem(
                "span",
                &[("id", "wb-verdict-pill"), ("class", verdict_cls)],
                &format!("Verdict: {verdict_str} · {total_rows} rows"),
            );
        });
        card.elem(
            "form",
            &[
                ("id", "workbench-form"),
                ("method", "get"),
                ("action", "/"),
                ("style", "display:flex;flex-direction:column;gap:10px;"),
            ],
            |f| {
                f.elem(
                    "div",
                    &[(
                        "style",
                        "display:flex;gap:8px;flex-wrap:wrap;align-items:center;",
                    )],
                    |row| {
                        row.void_elem(
                            "input",
                            &[
                                ("type", "hidden"),
                                ("name", "snapshot"),
                                ("value", &snap_id),
                            ],
                        );
                        row.void_elem(
                            "input",
                            &[("type", "hidden"), ("name", "tab"), ("value", "workbench")],
                        );
                        row.elem(
                            "select",
                            &[("id", "wb-question-select"), ("name", "question")],
                            |sel| {
                                for &q in SUPPORTED_QUESTIONS {
                                    sel.open_with("option", |o| {
                                        o.attr("value", q);
                                        o.bool_attr("selected", q == active_q);
                                    });
                                    sel.push_text(q);
                                    sel.close("option");
                                }
                            },
                        );
                        row.void_elem(
                            "input",
                            &[
                                ("type", "text"),
                                ("id", "wb-node-filter"),
                                ("name", "node_filter"),
                                ("list", "studio-nodes"),
                                ("value", node_filter),
                                ("placeholder", "Node glob / regex (optional)"),
                            ],
                        );
                        row.elem("datalist", &[("id", "studio-nodes")], |dl| {
                            for d in &devices {
                                dl.void_elem("option", &[("value", d)]);
                            }
                        });
                        row.text_elem(
                            "button",
                            &[
                                ("type", "submit"),
                                ("id", "wb-run-btn"),
                                ("class", "btn-sm"),
                            ],
                            "▶ Run Question",
                        );
                        row.text_elem(
                            "a",
                            &[
                                ("id", "wb-csv-link"),
                                ("class", "btn btn-ghost btn-sm"),
                                ("href", &csv_href),
                            ],
                            "Export CSV",
                        );
                    },
                );

                f.open_with("div", |a| {
                    a.attr("id", "nq-controls");
                    a.attr("class", "nq-controls");
                    if !is_nq {
                        a.attr("style", "display:none;");
                    }
                });
                f.elem("div", &[("class", "nq-field nq-field-path")], |fp| {
                    fp.elem("div", &[("class", "nq-label-row")], |lr| {
                        lr.text_elem("label", &[("for", "nq-path")], "Field Path");
                        lr.text_elem(
                            "span",
                            &[("class", "nq-hint mono")],
                            "a.b · map.* · list[*]",
                        );
                    });
                    fp.void_elem(
                        "input",
                        &[
                            ("type", "text"),
                            ("id", "nq-path"),
                            ("name", "path"),
                            ("class", "mono"),
                            ("value", nq_path),
                            (
                                "placeholder",
                                "e.g. management.time_and_naming.ntp_servers[*].address",
                            ),
                        ],
                    );
                });
                f.elem("div", &[("class", "nq-field nq-field-filter")], |ff| {
                    ff.text_elem("label", &[("for", "nq-filter")], "Value Filter");
                    ff.void_elem(
                        "input",
                        &[
                            ("type", "text"),
                            ("id", "nq-filter"),
                            ("name", "value_filter"),
                            ("class", "mono"),
                            ("value", nq_filter),
                            (
                                "placeholder",
                                r"optional exact, substring, or regex e.g. 192.0.2.123 or ^9\d{3}$",
                            ),
                        ],
                    );
                });
                f.elem(
                    "label",
                    &[("class", "nq-check"), ("for", "nq-distinct")],
                    |chk| {
                        chk.void_with("input", |a| {
                            a.attr("type", "checkbox");
                            a.attr("id", "nq-distinct");
                            a.attr("name", "distinct");
                            a.attr("value", "true");
                            a.bool_attr("checked", nq_distinct);
                        });
                        chk.text_elem("span", &[], "Group & Count Distinct");
                    },
                );
                f.close("div");

                f.text_elem(
                    "div",
                    &[
                        ("id", "wb-dynamic-params"),
                        ("class", "nq-controls"),
                        ("data-testid", "wb-dynamic-params"),
                        ("style", "display:none;"),
                    ],
                    "",
                );
            },
        );
        card.text_elem(
            "div",
            &[
                ("id", "wb-error-banner"),
                ("class", "banner banner-err"),
                ("style", "display:none;margin-top:10px;"),
            ],
            "",
        );
    });

    // Example Queries Card
    out.elem(
        "div",
        &[("class", "card"), ("id", "nq-examples-card")],
        |card| {
            card.elem("div", &[("class", "card-header")], |hdr| {
                hdr.text_elem("h3", &[], "Example Queries (Fleet Model Query)");
                hdr.text_elem(
                    "span",
                    &[("class", "pill pill-accent")],
                    &format!(
                        "{} examples · click to load & edit",
                        NEUTRAL_QUERY_EXAMPLES.len()
                    ),
                );
            });
            card.elem("div", &[("class", "nq-examples-grid")], |grid| {
                for ex in NEUTRAL_QUERY_EXAMPLES {
                    let is_active = is_nq
                        && nq_path.trim() == ex.path
                        && nq_filter.trim() == ex.value_filter
                        && nq_distinct == ex.distinct;
                    let cls = if is_active {
                        "nq-chip active"
                    } else {
                        "nq-chip"
                    };
                    let distinct_attr = if ex.distinct { "true" } else { "false" };
                    grid.elem(
                        "button",
                        &[
                            ("type", "button"),
                            ("class", cls),
                            ("data-nq-example", "true"),
                            ("data-nq-path", ex.path),
                            ("data-nq-filter", ex.value_filter),
                            ("data-nq-distinct", distinct_attr),
                        ],
                        |btn| {
                            btn.elem("div", &[("class", "nq-chip-top")], |top| {
                                top.text_elem(
                                    "span",
                                    &[("class", "pill nq-chip-cat")],
                                    ex.category,
                                );
                                if ex.distinct {
                                    top.text_elem(
                                        "span",
                                        &[("class", "pill pill-accent")],
                                        "distinct",
                                    );
                                }
                            });
                            btn.text_elem("div", &[("class", "nq-chip-title")], ex.title);
                            btn.text_elem("div", &[("class", "nq-chip-path mono")], ex.path);
                        },
                    );
                }
            });
        },
    );

    // Preset Queries Card
    if !presets.is_empty() {
        out.elem("div", &[("class", "card")], |card| {
            card.elem("div", &[("class", "card-header")], |hdr| {
                hdr.text_elem("h3", &[], "Preset Queries from Loaded JSON Scenario");
                hdr.text_elem(
                    "span",
                    &[("class", "pill pill-accent")],
                    &format!("{} presets", presets.len()),
                );
            });
            card.elem("div", &[("class", "lens-bar")], |bar| {
                for p in presets {
                    let pq = StudioQuery {
                        snapshot: Some(snap_id.clone()),
                        tab: Some("workbench".to_string()),
                        question: Some(p.question.clone()),
                        ..StudioQuery::default()
                    };
                    let href = format!("/?{}", pq.to_query_string());
                    let cls = if p.question == active_q {
                        "lens-pill active"
                    } else {
                        "lens-pill"
                    };
                    bar.text_elem("a", &[("class", cls), ("href", &href)], &p.name);
                }
            });
        });
    }

    // AnswerTable Card
    let needs_table_pagination = rows.len() > UI_PAGE_SIZE;
    let filter_attr = if needs_table_pagination {
        "data-paginate-filter"
    } else {
        "data-table-filter"
    };
    out.elem("div", &[("class", "card")], |card| {
        card.elem("div", &[("class", "card-header")], |hdr| {
            hdr.text_elem(
                "h3",
                &[("id", "wb-table-title")],
                &format!("AnswerTable: {active_q}"),
            );
            hdr.void_elem(
                "input",
                &[
                    ("type", "text"),
                    (filter_attr, "workbench-table"),
                    ("placeholder", "Filter rows..."),
                    ("style", "width:220px;"),
                ],
            );
        });
        card.elem("div", &[("class", "table-wrap")], |tw| {
            tw.elem(
                "table",
                &[("id", "workbench-table"), ("data-sortable", "true")],
                |tbl| {
                    tbl.elem("thead", &[], |th| {
                        th.elem("tr", &[], |tr| {
                            for c in &columns {
                                tr.text_elem("th", &[], c);
                            }
                        });
                    });
                    tbl.elem(
                        "tbody",
                        &[("data-paginate-container", "workbench-table")],
                        |tb| {
                            for row in rows.iter().take(UI_PAGE_SIZE) {
                                tb.elem("tr", &[], |tr| {
                                    for (ci, val) in row.iter().enumerate() {
                                        let col_lower = columns
                                            .get(ci)
                                            .map_or_else(String::new, |c| c.to_ascii_lowercase());
                                        if let Some(s) = val.as_str() {
                                            let lower = s.to_ascii_lowercase();
                                            if matches!(
                                                lower.as_str(),
                                                "unique_match"
                                                    | "compatible"
                                                    | "permit"
                                                    | "accepted"
                                                    | "deny"
                                                    | "dropped"
                                                    | "incompatible"
                                                    | "no_route"
                                                    | "proven"
                                                    | "conditional"
                                                    | "unverifiable"
                                            ) {
                                                let cls = verdict_pill_class(&lower);
                                                tr.elem("td", &[], |td| {
                                                    td.text_elem("span", &[("class", cls)], s);
                                                });
                                            } else if matches!(
                                                col_lower.as_str(),
                                                "node"
                                                    | "device"
                                                    | "hostname"
                                                    | "local_node"
                                                    | "remote_node"
                                            ) && !s.is_empty()
                                            {
                                                tr.elem("td", &[("class", "mono")], |td| {
                                                    td.text_elem(
                                                        "button",
                                                        &[
                                                            ("type", "button"),
                                                            ("class", "pill mono drill-chip"),
                                                            ("data-drill-kind", "device"),
                                                            ("data-drill-name", s),
                                                        ],
                                                        s,
                                                    );
                                                });
                                            } else if matches!(
                                                col_lower.as_str(),
                                                "samplenodes" | "sample_nodes"
                                            ) && !s.is_empty()
                                            {
                                                let html = render_sample_nodes_cell(s);
                                                tr.elem("td", &[("class", "mono")], |td| {
                                                    td.push_raw(&html);
                                                });
                                            } else {
                                                tr.text_elem("td", &[("class", "mono")], s);
                                            }
                                        } else {
                                            let html = structured::render_structured_value(val, 0);
                                            tr.elem("td", &[], |td| td.push_raw(&html));
                                        }
                                    }
                                });
                            }
                        },
                    );
                },
            );
        });
        if needs_table_pagination {
            push_pagination_bar(card, "workbench-table", rows.len(), UI_PAGE_SIZE, false);
            let table_payload = serde_json::json!({
                "columns": columns,
                "rows": rows,
            });
            push_paginate_json_script(card, "workbench-table", "table", &table_payload);
        }
    });

    // Rust / CLI Snippet Card
    out.elem("div", &[("class", "card")], |card| {
        card.elem("div", &[("class", "card-header")], |hdr| {
            hdr.text_elem("h3", &[], "Copy as Rust / CLI");
            hdr.text_elem(
                "button",
                &[
                    ("type", "button"),
                    ("class", "btn-ghost btn-sm"),
                    ("data-copy-target", "rust-snippet-pre"),
                ],
                "Copy Snippet",
            );
        });
        card.text_elem("pre", &[("id", "rust-snippet-pre")], &rust_snippet);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_runtime::{DatasetKind, Principal};
    use hier_config_server::{LazySnapshotStatsDto, SnapshotSummary};

    #[test]
    fn workbench_table_paginates_524_rows_at_100_without_250_row_cutoff() {
        let rows: Vec<serde_json::Value> = (0..524)
            .map(|i| {
                serde_json::json!({
                    "values": {
                        "node": format!("rtr-{i:04}"),
                        "prefix": format!("10.0.{}.{}/32", i / 256, i % 256),
                    }
                })
            })
            .collect();
        let stats = LazySnapshotStatsDto {
            total_devices: 524,
            hydrated_devices: 524,
            tier0_queries: 0,
            tier1_queries: 0,
            tier2_queries: 0,
            tier3_queries: 0,
        };
        let resp = QuestionResponse {
            question: "routes".to_string(),
            epistemic_verdict: "proven".to_string(),
            row_count: 524,
            table: serde_json::json!({
                "columns": [{"name": "node"}, {"name": "prefix"}],
                "rows": rows,
            }),
            stats,
            revision: 1,
            reference: None,
        };
        let data = StudioPageData {
            principal: Principal::local_default(false),
            read_only: false,
            diag_enabled: false,
            diag_count: 0,
            diag_log_path: None,
            query: StudioQuery::default(),
            snapshots: Vec::new(),
            catalog: Vec::new(),
            active_snapshot: Some(SnapshotSummary {
                id: "snap-wb".to_string(),
                kind: DatasetKind::DeclarativeScenario,
                name: "snap-wb".to_string(),
                description: None,
                devices: Vec::new(),
                host_count: 0,
                load_duration_ms: 1,
                preset_queries: Vec::new(),
                stats,
                revision: 1,
            }),
            device_model: None,
            translation: None,
            question_result: Some(resp),
            graph: None,
            trace_summary: None,
            stage_result: None,
            fleet_health: None,
            assertions: Vec::new(),
            banner: None,
        };

        let mut html = SafeHtml::new();
        push_workbench_section(&mut html, &data);
        let rendered = html.into_string();

        // Initial SSR <tbody> has exactly 100 rows (rtr-0000..rtr-0099), not 250+
        let tbody_start = rendered
            .find("data-paginate-container=\"workbench-table\">")
            .expect("missing workbench tbody");
        let tbody_end = rendered[tbody_start..]
            .find("</tbody>")
            .expect("missing </tbody>");
        let tbody_html = &rendered[tbody_start..tbody_start + tbody_end];
        assert_eq!(tbody_html.matches("<tr>").count(), 100);
        assert!(tbody_html.contains("rtr-0099"));
        assert!(!tbody_html.contains("rtr-0100"));

        // Pagination bar + full 524-row JSON payload include rows past old 250 cutoff
        assert!(rendered.contains("data-paginate-bar=\"workbench-table\""));
        assert!(rendered.contains("data-paginate-filter=\"workbench-table\""));
        assert!(rendered.contains("data-paginate-source=\"workbench-table\""));
        assert!(rendered.contains("Showing 1\u{2013}100 of 524 · Page 1/6"));
        assert!(rendered.contains("rtr-0523"));
    }
}
