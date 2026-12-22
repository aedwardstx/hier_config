//! Top-level HTML5 document shell, header, navigation, drawers, modals, and embedded scripts.

use hier_config_runtime::{Capability, DatasetCatalogEntry, DatasetKind};

use crate::assets::{STUDIO_CSS, STUDIO_JS};
use crate::html::{SafeHtml, escape_script_raw, safe_script_json};

use super::{
    LARGE_FLEET_UI_THRESHOLD, StudioPageData, assertions, explorer, format_count, health, topology,
    workbench,
};

#[allow(clippy::too_many_lines)]
pub(super) fn render_document(data: &StudioPageData) -> String {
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

    let catalog_count = data.catalog.len();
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
                "fold": data.query.fold.unwrap_or_else(|| data.graph.as_ref().is_some_and(|g| g.auto_folded)),
                "coi": data.query.coi.as_deref().unwrap_or(""),
                "coiHops": data.query.coi_hops.unwrap_or(2),
                "nodeRegex": data.query.node_regex.as_deref().unwrap_or(""),
                "cohortRegex": data.query.cohort_regex.as_deref().unwrap_or(""),
                "expandCohort": data.query.expand_cohort.as_deref().unwrap_or(""),
                "expandAll": data.query.expand_all.unwrap_or(false),
                "domain": data.query.active_domain(),
                "readOnly": data.read_only,
                "totalDevices": total_devices,
                "largeFleet": is_large_fleet,
                "diagEnabled": data.diag_enabled,
                "diagCount": data.diag_count,
                "diagLogPath": data.diag_log_path,
            })),
        ),
        (
            "studio-graph-data",
            data.graph.as_ref().map_or_else(
                || "null".to_string(),
                |g| safe_script_json(&g.clone().into_compact()),
            ),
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

    let mut out = SafeHtml::with_capacity(STUDIO_CSS.len() + STUDIO_JS.len() + 32 * 1024);
    out.push_raw("<!doctype html><html lang=\"en\" data-theme=\"dark\">");
    out.elem("head", &[], |h| {
        h.void_elem("meta", &[("charset", "utf-8")]);
        h.void_elem(
            "meta",
            &[
                ("name", "viewport"),
                ("content", "width=device-width, initial-scale=1"),
            ],
        );
        h.text_elem("title", &[], "hier_config Studio");
        h.open("style", &[]);
        h.push_raw(STUDIO_CSS);
        h.close("style");
    });

    out.elem("body", &[], |b| {
        // Header
        b.elem("header", &[("class", "studio-header")], |hdr| {
            hdr.elem("div", &[("class", "header-left")], |left| {
                left.elem("a", &[("class", "brand"), ("href", "/")], |a| {
                    a.text_elem("span", &[("class", "brand-mark")], "hc");
                    a.text_elem("span", &[], "hier_config Studio");
                });
                left.elem(
                    "form",
                    &[
                        ("method", "get"),
                        ("action", "/"),
                        ("style", "display:flex;gap:6px;align-items:center;"),
                    ],
                    |f| {
                        f.void_elem("input", &[("type", "hidden"), ("name", "tab"), ("value", &active_tab)]);
                        f.elem(
                            "select",
                            &[
                                ("name", "snapshot"),
                                ("aria-label", "Active Snapshot"),
                                ("style", "max-width:260px;"),
                            ],
                            |sel| {
                                sel.text_elem("option", &[("value", "")], "-- Loaded Snapshots --");
                                for s in &data.snapshots {
                                    let dev_count = s.stats.total_devices.max(s.devices.len());
                                    let label = format!("{} ({dev_count} devs)", s.id);
                                    sel.open_with("option", |o| {
                                        o.attr("value", &s.id);
                                        o.bool_attr("selected", s.id == active_id);
                                    });
                                    sel.push_text(&label);
                                    sel.close("option");
                                }
                            },
                        );
                        f.text_elem("button", &[("type", "submit"), ("class", "btn-ghost btn-sm")], "Switch");
                    },
                );
                left.text_elem(
                    "button",
                    &[
                        ("type", "button"),
                        ("id", "studio-dataset-trigger"),
                        ("class", "btn-ghost btn-sm"),
                        ("data-testid", "dataset-switcher-btn"),
                    ],
                    &format!("⊞ Datasets ({catalog_count})"),
                );
                left.elem(
                    "button",
                    &[
                        ("type", "button"),
                        ("id", "studio-cmd-trigger"),
                        ("class", "btn-ghost btn-sm"),
                        ("data-testid", "command-palette-btn"),
                    ],
                    |btn| {
                        btn.text_elem("span", &[], "⌕ Search");
                        btn.text_elem("span", &[("class", "kbd")], "⌘K");
                    },
                );
            });

            hdr.elem("div", &[("class", "header-right")], |right| {
                right.text_elem(
                    "span",
                    &[("class", "pill mono"), ("data-testid", "lazy-stats-pill")],
                    &hydration_pill,
                );
                if data.diag_enabled {
                    right.text_elem(
                        "button",
                        &[
                            ("type", "button"),
                            ("id", "studio-diag-trigger"),
                            ("class", "pill pill-warn mono"),
                            ("style", "cursor:pointer;"),
                            ("data-testid", "diag-status-pill"),
                        ],
                        &format!("Diag ({})", data.diag_count),
                    );
                }
                if data.read_only {
                    right.text_elem(
                        "span",
                        &[("class", "pill pill-ro"), ("data-testid", "read-only-badge")],
                        "READ-ONLY",
                    );
                }
                right.text_elem(
                    "button",
                    &[
                        ("type", "button"),
                        ("id", "studio-theme-toggle"),
                        ("class", "btn-ghost btn-sm"),
                        ("data-testid", "theme-toggle"),
                    ],
                    "☀ Light",
                );
                right.text_elem("a", &[("class", "pill"), ("href", "/api/v1/openapi.json")], "OpenAPI 3.1");
            });
        });

        // Navigation Tabs
        b.elem("nav", &[("class", "studio-nav")], |nav| {
            nav.elem("div", &[("class", "nav-tabs")], |tabs| {
                for (slug, label, tid) in [
                    ("topology", "◎ Topology Canvas & What-If", None),
                    ("explorer", "▤ 3-Pane Provenance Explorer", None),
                    ("workbench", "⚡ Question Workbench", None),
                    ("assertions", "✓ Assertions", Some("nav-assertions-tab")),
                    ("health", "⛨ Fleet Health", None),
                ] {
                    let href = tab_href(slug);
                    tabs.open_with("a", |a| {
                        a.attr("href", &href);
                        if active_tab == slug {
                            a.attr("class", "active");
                        }
                        a.opt_attr("data-testid", tid);
                    });
                    tabs.push_text(label);
                    tabs.close("a");
                }
            });
            if let Some(s) = &data.active_snapshot {
                nav.text_elem(
                    "div",
                    &[
                        ("class", "muted mono"),
                        ("style", "font-size:11.5px;white-space:nowrap;"),
                    ],
                    &format!("{} · {} devices · {} hosts", s.id, s.devices.len(), s.host_count),
                );
            }
        });

        // Main Content
        b.elem("main", &[("class", "studio-main")], |main| {
            if let Some(msg) = &data.banner {
                main.elem("div", &[("class", "banner")], |bn| {
                    bn.text_elem("span", &[], "⚠");
                    bn.text_elem("span", &[], msg);
                });
            }
            match active_tab.as_str() {
                "explorer" => explorer::push_explorer_section(main, data),
                "workbench" => workbench::push_workbench_section(main, data),
                "assertions" => assertions::push_assertions_section(main, data),
                "health" => health::push_health_section(main, data),
                _ => topology::push_topology_section(main, data, can_mutate),
            }
        });

        // Slide-over Inspector Drawer
        b.elem(
            "aside",
            &[
                ("class", "inspector-drawer"),
                ("id", "studio-inspector"),
                ("data-testid", "inspector-drawer"),
                ("aria-label", "Inspector Drawer"),
            ],
            |d| {
                d.text_elem(
                    "div",
                    &[
                        ("class", "panel-resize-handle panel-resize-x"),
                        ("data-testid", "inspector-resize-handle"),
                        ("data-resize-key", "inspector_w"),
                        ("data-resize-target", "studio-inspector"),
                        ("data-resize-axis", "x-left"),
                        ("data-resize-min", "320"),
                        ("data-resize-max", "920"),
                        ("data-resize-default", "420"),
                        ("title", "Drag to resize · Double-click to reset"),
                    ],
                    "",
                );
                d.elem("div", &[("class", "drawer-header")], |dh| {
                    dh.elem("div", &[], |t| {
                        t.text_elem("h3", &[("id", "inspector-title"), ("style", "margin:0 0 6px 0;font-size:15px;")], "Inspector");
                        t.text_elem("div", &[("id", "inspector-sub"), ("style", "display:flex;flex-wrap:wrap;gap:5px;")], "");
                    });
                    dh.text_elem(
                        "button",
                        &[
                            ("type", "button"),
                            ("id", "inspector-close"),
                            ("class", "btn-ghost btn-sm"),
                            ("aria-label", "Close Inspector"),
                        ],
                        "✕",
                    );
                });
                d.elem("div", &[("class", "drawer-body"), ("id", "inspector-body")], |db| {
                    db.text_elem(
                        "p",
                        &[("class", "muted")],
                        "Click any device node or relationship edge on the canvas to inspect its protocol state, peers, and provenance.",
                    );
                });
            },
        );

        // Diagnostics Drawer
        if data.diag_enabled {
            let path_display = data
                .diag_log_path
                .as_deref()
                .unwrap_or("in-memory ring buffer");
            b.elem(
                "aside",
                &[
                    ("class", "inspector-drawer"),
                    ("id", "studio-diag-drawer"),
                    ("data-testid", "diag-drawer"),
                    ("aria-label", "Diagnostics Drawer"),
                ],
                |d| {
                    d.text_elem(
                        "div",
                        &[
                            ("class", "panel-resize-handle panel-resize-x"),
                            ("data-testid", "diag-resize-handle"),
                            ("data-resize-key", "diag_w"),
                            ("data-resize-target", "studio-diag-drawer"),
                            ("data-resize-axis", "x-left"),
                            ("data-resize-min", "320"),
                            ("data-resize-max", "920"),
                            ("data-resize-default", "420"),
                            ("title", "Drag to resize · Double-click to reset"),
                        ],
                        "",
                    );
                    d.elem("div", &[("class", "drawer-header")], |dh| {
                        dh.elem("div", &[], |t| {
                            t.text_elem("h3", &[("style", "margin:0 0 6px 0;font-size:15px;")], "Diagnostics Capture");
                            t.text_elem(
                                "div",
                                &[
                                    ("class", "muted mono"),
                                    ("id", "diag-log-path"),
                                    ("style", "font-size:11px;word-break:break-all;"),
                                ],
                                path_display,
                            );
                        });
                        dh.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("id", "diag-close"),
                                ("class", "btn-ghost btn-sm"),
                                ("aria-label", "Close Diagnostics"),
                            ],
                            "✕",
                        );
                    });
                    d.elem("div", &[("class", "drawer-body")], |db| {
                        db.elem("div", &[("style", "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;")], |bar| {
                            bar.text_elem(
                                "button",
                                &[
                                    ("type", "button"),
                                    ("id", "diag-copy-prompt-btn"),
                                    ("class", "btn btn-sm"),
                                    ("data-testid", "diag-copy-prompt-btn"),
                                ],
                                "Copy Agent Prompt",
                            );
                            bar.text_elem("button", &[("type", "button"), ("id", "diag-refresh-btn"), ("class", "btn-ghost btn-sm")], "Refresh");
                            bar.text_elem("button", &[("type", "button"), ("id", "diag-clear-btn"), ("class", "btn-ghost btn-sm")], "Clear");
                        });
                        db.text_elem("div", &[("id", "diag-copy-status"), ("class", "muted"), ("style", "font-size:11.5px;margin-bottom:10px;")], "");
                        db.elem("div", &[("id", "diag-drawer-body")], |inner| {
                            inner.text_elem("p", &[("class", "muted")], "Loading diagnostics bundle...");
                        });
                    });
                },
            );
        }

        // Command Palette Modal
        b.elem(
            "div",
            &[
                ("class", "modal-backdrop"),
                ("id", "studio-cmd-modal"),
                ("data-testid", "command-palette"),
            ],
            |m| {
                m.elem("div", &[("class", "modal-panel"), ("role", "dialog"), ("aria-label", "Quick Search")], |p| {
                    p.elem("div", &[("class", "modal-search")], |s| {
                        s.text_elem("span", &[("class", "muted")], "⌕");
                        s.void_elem(
                            "input",
                            &[
                                ("type", "text"),
                                ("id", "studio-cmd-input"),
                                ("placeholder", "Jump to device, IP, VRF, link, dataset, or question..."),
                            ],
                        );
                        s.text_elem("span", &[("class", "kbd")], "ESC");
                    });
                    p.text_elem("div", &[("class", "modal-list"), ("id", "studio-cmd-list")], "");
                });
            },
        );

        // Full Neutral Model Modal
        b.elem(
            "div",
            &[
                ("class", "modal-backdrop"),
                ("id", "studio-model-modal"),
                ("data-testid", "neutral-model-modal"),
            ],
            |m| {
                m.elem(
                    "div",
                    &[
                        ("class", "modal-panel nm-wide-modal"),
                        ("role", "dialog"),
                        ("aria-label", "Full Neutral Model Explorer"),
                    ],
                    |p| {
                        p.elem("div", &[("class", "drawer-header")], |dh| {
                            dh.elem("div", &[], |t| {
                                t.text_elem("h3", &[("id", "model-modal-title"), ("style", "margin:0 0 4px 0;font-size:16px;")], "Neutral Model Explorer");
                                t.text_elem("div", &[("id", "model-modal-sub"), ("style", "display:flex;flex-wrap:wrap;gap:6px;")], "");
                            });
                            dh.text_elem(
                                "button",
                                &[
                                    ("type", "button"),
                                    ("id", "model-modal-close"),
                                    ("class", "btn-ghost btn-sm"),
                                    ("aria-label", "Close Neutral Model Modal"),
                                ],
                                "✕",
                            );
                        });
                        p.text_elem("div", &[("id", "model-modal-body"), ("class", "drawer-body")], "");
                    },
                );
            },
        );

        // Unified Drill-Down Modal
        b.elem(
            "div",
            &[
                ("class", "modal-backdrop"),
                ("id", "studio-drill-modal"),
                ("data-testid", "drilldown-modal"),
            ],
            |m| {
                m.elem(
                    "div",
                    &[
                        ("class", "modal-panel nm-wide-modal"),
                        ("role", "dialog"),
                        ("aria-label", "Entity Detail Drill-Down"),
                    ],
                    |p| {
                        p.elem("div", &[("class", "drawer-header")], |dh| {
                            dh.elem("div", &[("style", "min-width:0;flex:1;")], |t| {
                                t.text_elem(
                                    "div",
                                    &[
                                        ("id", "drill-breadcrumbs"),
                                        ("class", "drill-breadcrumbs"),
                                        ("data-testid", "drilldown-breadcrumbs"),
                                    ],
                                    "",
                                );
                                t.text_elem("h3", &[("id", "drill-title"), ("style", "margin:0 0 4px 0;font-size:16px;")], "Entity Detail");
                                t.text_elem("div", &[("id", "drill-sub"), ("style", "display:flex;flex-wrap:wrap;gap:6px;")], "");
                            });
                            dh.elem("div", &[("style", "display:flex;gap:6px;align-items:center;")], |btns| {
                                btns.text_elem(
                                    "button",
                                    &[
                                        ("type", "button"),
                                        ("id", "drill-back"),
                                        ("class", "btn-ghost btn-sm"),
                                        ("style", "display:none;"),
                                        ("aria-label", "Back in drill-down history"),
                                    ],
                                    "← Back",
                                );
                                btns.text_elem(
                                    "button",
                                    &[
                                        ("type", "button"),
                                        ("id", "drill-close"),
                                        ("class", "btn-ghost btn-sm"),
                                        ("aria-label", "Close Detail Drill-Down"),
                                    ],
                                    "✕",
                                );
                            });
                        });
                        p.text_elem("div", &[("id", "drill-body"), ("class", "drawer-body")], "");
                    },
                );
            },
        );

        // Dataset Switcher Modal
        push_dataset_modal(b, &data.catalog, &active_tab, data.read_only);

        // Embedded JSON Payloads & JS Bundle
        for (id, json) in script_payloads {
            b.script_json_raw(id, &json);
        }
        b.open("script", &[]);
        b.push_raw(STUDIO_JS);
        b.close("script");
    });

    out.push_raw("</html>");
    out.into_string()
}

#[allow(clippy::too_many_lines)]
fn push_dataset_modal(
    out: &mut SafeHtml,
    catalog: &[DatasetCatalogEntry],
    active_tab: &str,
    read_only: bool,
) {
    out.elem(
        "div",
        &[
            ("class", "modal-backdrop"),
            ("id", "studio-dataset-modal"),
            ("data-testid", "dataset-modal"),
        ],
        |m| {
            m.elem(
                "div",
                &[
                    ("class", "modal-panel"),
                    ("style", "width:min(920px,96vw);"),
                    ("role", "dialog"),
                    ("aria-label", "Dataset Switcher"),
                ],
                |p| {
                    p.elem("div", &[("class", "modal-search")], |s| {
                        s.text_elem("span", &[("class", "muted")], "⊞");
                        s.void_elem(
                            "input",
                            &[
                                ("type", "text"),
                                ("id", "studio-dataset-search"),
                                ("placeholder", "Filter examples & native JSON scenarios..."),
                            ],
                        );
                        s.elem("div", &[("style", "display:flex;gap:4px;")], |flt| {
                            for (slug, label) in [
                                ("all", "All"),
                                ("example_dir", "Examples"),
                                ("declarative_scenario", "Scenarios"),
                                ("loaded", "Loaded"),
                            ] {
                                let cls = if slug == "all" { "lens-pill active" } else { "lens-pill" };
                                flt.text_elem(
                                    "button",
                                    &[("type", "button"), ("class", cls), ("data-ds-filter", slug)],
                                    label,
                                );
                            }
                        });
                        s.text_elem("button", &[("type", "button"), ("id", "studio-dataset-close"), ("class", "btn-ghost btn-sm")], "✕");
                    });

                    p.elem("div", &[("class", "dir-loader-bar"), ("data-testid", "load-directory-form")], |bar| {
                        if read_only {
                            bar.elem("div", &[("style", "display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;")], |ro| {
                                ro.text_elem("span", &[("class", "muted"), ("style", "font-size:12px;")], "Load Local Config Directory is disabled in --read-only mode.");
                                ro.text_elem("span", &[("class", "pill pill-ro")], "READ-ONLY");
                            });
                        } else {
                            bar.elem("form", &[("id", "studio-load-dir-form"), ("style", "display:flex;gap:8px;align-items:center;flex-wrap:wrap;width:100%;")], |f| {
                                f.text_elem("span", &[("class", "muted"), ("style", "font-size:11.5px;font-weight:600;white-space:nowrap;")], "Load Local Config Directory:");
                                f.void_with("input", |a| {
                                    a.attr("type", "text");
                                    a.attr("id", "studio-load-dir-path");
                                    a.attr("name", "path");
                                    a.attr("placeholder", "/path/to/network/configs");
                                    a.attr("style", "flex:1;min-width:220px;");
                                    a.bool_attr("required", true);
                                });
                                f.void_elem(
                                    "input",
                                    &[
                                        ("type", "text"),
                                        ("id", "studio-load-dir-name"),
                                        ("name", "name"),
                                        ("placeholder", "Optional snapshot name"),
                                        ("style", "width:180px;"),
                                    ],
                                );
                                f.text_elem("button", &[("type", "submit"), ("class", "btn-sm"), ("id", "studio-load-dir-btn")], "Load Directory");
                                f.text_elem("span", &[("id", "studio-load-dir-status"), ("class", "muted"), ("style", "font-size:11.5px;")], "");
                            });
                        }
                    });

                    p.elem("div", &[("class", "dataset-grid")], |grid| {
                        for entry in catalog {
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
                            let desc = entry.description.as_deref().unwrap_or(
                                "Multi-vendor network topology & verification dataset",
                            );
                            let loaded_str = if entry.loaded { "true" } else { "false" };
                            grid.elem(
                                "div",
                                &[
                                    ("class", "dataset-card"),
                                    ("data-ds-search", &search_blob),
                                    ("data-ds-kind", kind_slug),
                                    ("data-ds-loaded", loaded_str),
                                ],
                                |card| {
                                    card.elem("div", &[], |top| {
                                        top.elem("div", &[("style", "display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:4px;")], |row| {
                                            row.text_elem("strong", &[("class", "mono"), ("style", "font-size:12px;word-break:break-all;")], &entry.id);
                                            row.text_elem(
                                                "span",
                                                &[("class", if entry.loaded { "pill pill-ok" } else { "pill" })],
                                                if entry.loaded { "Loaded" } else { kind_label },
                                            );
                                        });
                                        top.text_elem("div", &[("class", "muted"), ("style", "font-size:11.5px;margin-bottom:8px;")], desc);
                                    });
                                    card.elem("div", &[("style", "display:flex;align-items:center;justify-content:space-between;gap:8px;")], |bot| {
                                        bot.text_elem(
                                            "span",
                                            &[("class", "muted mono"), ("style", "font-size:11px;")],
                                            &format!("{} devs · {} presets", entry.device_count, entry.preset_count),
                                        );
                                        bot.elem("form", &[("method", "post"), ("action", "/ui/load-dataset"), ("style", "margin:0;")], |f| {
                                            f.void_elem("input", &[("type", "hidden"), ("name", "dataset_id"), ("value", &entry.id)]);
                                            f.void_elem("input", &[("type", "hidden"), ("name", "tab"), ("value", active_tab)]);
                                            f.text_elem("button", &[("type", "submit"), ("class", "btn-sm")], "Load");
                                        });
                                    });
                                },
                            );
                        }
                    });
                },
            );
        },
    );
}
