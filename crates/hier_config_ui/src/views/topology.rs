//! Topology Canvas, Relationship Explorer, Flow Playback, and What-If Sandbox SSR renderer.

use hier_config_server::{StageDiffResponse, StageRemediationResponse};
use hier_config_viz::{CANVAS_RENDER_NODE_THRESHOLD, GroupBy, LayoutMode, Lens, VisualGraph};

use crate::html::SafeHtml;
use crate::state::url_encode;

use super::{
    StudioPageData, UI_PAGE_SIZE, format_count, paginate_devices, push_diff_box, verdict_pill_class,
};

#[allow(clippy::too_many_lines)]
pub(super) fn push_topology_section(out: &mut SafeHtml, data: &StudioPageData, can_mutate: bool) {
    let Some(snap) = &data.active_snapshot else {
        out.elem("div", &[("class", "card"), ("style", "text-align:center;padding:42px 20px;")], |c| {
            c.text_elem("h2", &[("style", "font-size:18px;margin-bottom:8px;")], "Welcome to hier_config Studio");
            c.text_elem(
                "p",
                &[("class", "muted"), ("style", "max-width:560px;margin:0 auto 16px;")],
                "Open the Dataset Switcher above to load any multi-vendor example or declarative JSON scenario and explore its interactive 6-lens topology, provenance, and what-if impact.",
            );
        });
        return;
    };

    let snap_id = snap.id.clone();
    let active_lens = data.query.active_lens().to_string();
    let active_group_by = data.query.active_group_by().to_string();
    let active_layout = data.query.active_layout().to_string();
    let include_mgmt = data.query.include_mgmt.unwrap_or(false);
    let coi = data.query.coi.as_deref().unwrap_or("");
    let coi_hops = data.query.coi_hops.unwrap_or(2);
    let node_regex = data.query.node_regex.as_deref().unwrap_or("");
    let cohort_regex = data.query.cohort_regex.as_deref().unwrap_or("");
    let expand_cohort = data
        .query
        .expand_cohort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let expand_all = data.query.expand_all.unwrap_or(false);
    let graph = data.graph.as_ref();
    let visible_nodes_count = graph.map_or(0, |g| g.nodes.len());
    let total_snap_devices = snap.stats.total_devices.max(snap.devices.len());
    let use_canvas_default =
        visible_nodes_count > CANVAS_RENDER_NODE_THRESHOLD || total_snap_devices > 1_200;
    let svg_markup = if use_canvas_default {
        String::new()
    } else {
        graph.map_or_else(String::new, VisualGraph::to_svg)
    };
    let edges = graph.map_or(&[][..], |g| g.edges.as_slice());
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
    for edge in edges {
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
    let dropdown_cap = if total_snap_devices > 200 { 16 } else { 100 };
    let dropdown_devices = &paged_devices[..paged_devices.len().min(dropdown_cap)];
    let total_edges = edges.len();
    let edge_pages = total_edges.div_ceil(UI_PAGE_SIZE).max(1);
    let edge_start = (current_page.min(edge_pages) - 1) * UI_PAGE_SIZE;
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
    if let Some(ec) = expand_cohort {
        api_graph_prefix.push_str("&expand_cohort=");
        api_graph_prefix.push_str(&url_encode(ec));
    }
    if !coi.trim().is_empty() {
        api_graph_prefix.push_str("&coi=");
        api_graph_prefix.push_str(&url_encode(coi.trim()));
        api_graph_prefix.push_str("&coi_hops=");
        api_graph_prefix.push_str(&coi_hops.to_string());
    }
    if expand_all {
        api_graph_prefix.push_str("&expand_all=true");
    }
    api_graph_prefix.push_str("&format=");

    out.elem("div", &[("class", "topology-shell")], |shell| {
        shell.elem("div", &[("class", "card"), ("style", "padding:14px;")], |card| {
            // Lens Bar + Export Links
            card.elem("div", &[("class", "card-header"), ("style", "margin-bottom:10px;")], |hdr| {
                hdr.elem("div", &[("class", "lens-bar"), ("data-testid", "topology-lens-bar")], |bar| {
                    for lens in Lens::ALL {
                        let href = data.query.topology_href(&snap_id, lens.as_str(), effective_fold, true);
                        let cls = if lens.as_str() == active_lens { "lens-pill active" } else { "lens-pill" };
                        if lens.as_str() == "epistemic_trust" {
                            let (proven_n, cond_n, unv_n) = data.graph.as_ref().map_or((0, 0, 0), |g| {
                                g.nodes.iter().fold((0_usize, 0_usize, 0_usize), |(p, c, u), n| {
                                    match n.epistemic_verdict.as_str() {
                                        "unverifiable" => (p, c, u + 1),
                                        "conditional" => (p, c + 1, u),
                                        _ => (p + 1, c, u),
                                    }
                                })
                            });
                            bar.elem("span", &[("class", "lens-pill-wrap")], |wrap| {
                                wrap.text_elem(
                                    "a",
                                    &[
                                        ("href", &href),
                                        ("class", cls),
                                        ("data-lens-pill", lens.as_str()),
                                        ("aria-describedby", "epistemic-trust-tooltip"),
                                    ],
                                    lens.label(),
                                );
                                wrap.elem(
                                    "div",
                                    &[
                                        ("id", "epistemic-trust-tooltip"),
                                        ("class", "epistemic-tooltip"),
                                        ("role", "tooltip"),
                                        ("data-testid", "epistemic-trust-tooltip"),
                                    ],
                                    |tt| {
                                        tt.text_elem("div", &[("style", "font-weight:650;font-size:12.5px;margin-bottom:4px;")], "What is Epistemic Trust?");
                                        tt.elem("div", &[("class", "muted"), ("style", "font-size:11.5px;line-height:1.45;margin-bottom:8px;")], |desc| {
                                            desc.push_text("Shows how completely each device's forwarding & control-plane config is modeled in NeutralConfig vs. unmodeled ResidualConfig — ");
                                            desc.text_elem("strong", &[("style", "color:var(--ok);")], "Proven");
                                            desc.push_text(" (emerald: 0 unmodeled forwarding lines), ");
                                            desc.text_elem("strong", &[("style", "color:var(--warn);")], "Conditional");
                                            desc.push_text(" (amber: partial residuals), ");
                                            desc.text_elem("strong", &[("style", "color:var(--err);")], "Unverifiable");
                                            desc.push_text(" (rose: critical unmodeled lines) — and distinguishes explicit L1 physical links (solid emerald) vs. inferred L3/VLAN links (dashed sky-blue).");
                                        });
                                        tt.elem("div", &[("style", "display:flex;gap:5px;flex-wrap:wrap;align-items:center;")], |pills| {
                                            pills.text_elem("span", &[("class", "pill pill-ok")], &format!("Proven: {proven_n}"));
                                            pills.text_elem("span", &[("class", "pill pill-warn")], &format!("Conditional: {cond_n}"));
                                            pills.text_elem("span", &[("class", "pill pill-err")], &format!("Unverifiable: {unv_n}"));
                                            pills.elem("span", &[("class", "pill")], |p| {
                                                p.text_elem("span", &[("class", "legend-swatch"), ("style", "background:#22c55e;")], "");
                                                p.push_text("Explicit L1");
                                            });
                                            pills.elem("span", &[("class", "pill")], |p| {
                                                p.text_elem("span", &[("class", "legend-swatch"), ("style", "background:#38bdf8;border-bottom:2px dashed #38bdf8;height:0;")], "");
                                                p.push_text("Inferred L3/VLAN");
                                            });
                                        });
                                    },
                                );
                            });
                        } else {
                            bar.text_elem(
                                "a",
                                &[("href", &href), ("class", cls), ("data-lens-pill", lens.as_str())],
                                lens.label(),
                            );
                        }
                    }
                });
                hdr.elem("div", &[("style", "display:flex;align-items:center;gap:6px;flex-wrap:wrap;")], |right| {
                    right.text_elem("span", &[("class", "pill mono"), ("id", "viz-stats-pill")], &stats_line);
                    for (fmt, lbl) in [("mermaid", "Mermaid"), ("dot", "DOT"), ("svg", "SVG")] {
                        right.text_elem("a", &[("class", "pill"), ("href", &format!("{api_graph_prefix}{fmt}"))], lbl);
                    }
                });
            });

            // Projection Form
            card.elem(
                "form",
                &[
                    ("id", "topo-projection-form"),
                    ("data-testid", "topology-projection-form"),
                    ("method", "get"),
                    ("action", "/"),
                    ("style", "display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px;"),
                ],
                |f| {
                    f.void_elem("input", &[("type", "hidden"), ("name", "snapshot"), ("value", &snap_id)]);
                    f.void_elem("input", &[("type", "hidden"), ("name", "tab"), ("value", "topology")]);
                    f.void_elem("input", &[("type", "hidden"), ("name", "lens"), ("value", &active_lens)]);
                    f.void_elem("input", &[("type", "hidden"), ("name", "include_mgmt"), ("value", &include_mgmt.to_string())]);
                    if let Some(ec) = expand_cohort {
                        f.void_elem("input", &[("type", "hidden"), ("name", "expand_cohort"), ("value", ec)]);
                    }
                    f.elem(
                        "select",
                        &[
                            ("name", "group_by"),
                            ("aria-label", "Group By"),
                            ("data-testid", "group-by-select"),
                            ("data-auto-submit", "true"),
                            ("title", "Group swimlanes or affinity clusters by"),
                        ],
                        |sel| {
                            for gb in GroupBy::ALL {
                                let slug = gb.as_str();
                                sel.open_with("option", |o| {
                                    o.attr("value", slug);
                                    o.bool_attr("selected", slug == active_group_by);
                                });
                                sel.push_text(&format!("Group: {}", gb.label()));
                                sel.close("option");
                            }
                        },
                    );
                    f.elem(
                        "select",
                        &[
                            ("name", "layout"),
                            ("aria-label", "Layout Mode"),
                            ("data-testid", "layout-mode-select"),
                            ("data-auto-submit", "true"),
                            ("title", "Spatial layout engine (Organic Force auto-engages above 30 nodes)"),
                        ],
                        |sel| {
                            sel.open_with("option", |o| {
                                o.attr("value", "auto");
                                o.bool_attr("selected", active_layout == "auto");
                            });
                            sel.push_text("Layout: Auto (Organic > 30)");
                            sel.close("option");
                            for lm in LayoutMode::ALL {
                                let slug = lm.as_str();
                                sel.open_with("option", |o| {
                                    o.attr("value", slug);
                                    o.bool_attr("selected", slug == active_layout);
                                });
                                sel.push_text(&format!("Layout: {}", lm.label()));
                                sel.close("option");
                            }
                        },
                    );
                    f.void_elem(
                        "input",
                        &[
                            ("type", "text"),
                            ("name", "node_regex"),
                            ("id", "topo-node-regex"),
                            ("data-testid", "node-regex-input"),
                            ("value", node_regex),
                            ("placeholder", "Filter regex (e.g. ^ar-)"),
                            ("title", "Filter devices by regex (renders all matched devices together on canvas)"),
                            ("style", "width:175px;"),
                        ],
                    );
                    f.void_elem(
                        "input",
                        &[
                            ("type", "text"),
                            ("name", "cohort_regex"),
                            ("id", "topo-cohort-regex"),
                            ("data-testid", "cohort-regex-input"),
                            ("value", cohort_regex),
                            ("placeholder", "Cohort regex (e.g. ^([^-]+)-)"),
                            ("title", "Group devices into custom cohorts using capture group 1"),
                            ("style", "width:195px;"),
                        ],
                    );
                    f.text_elem(
                        "button",
                        &[
                            ("type", "button"),
                            ("id", "save-cohort-btn"),
                            ("data-testid", "save-cohort-btn"),
                            ("class", "btn-ghost btn-sm"),
                            ("title", "Save current regex filter/cohort preset to browser storage"),
                        ],
                        "+ Save Cohort",
                    );
                    f.elem(
                        "label",
                        &[
                            ("class", "pill"),
                            ("style", "cursor:pointer;"),
                            ("title", "Show all devices on the hardware-accelerated canvas without auto-folding"),
                        ],
                        |lbl| {
                            lbl.void_with("input", |a| {
                                a.attr("type", "checkbox");
                                a.attr("name", "expand_all");
                                a.attr("value", "true");
                                a.bool_attr("checked", expand_all);
                                a.attr("data-testid", "expand-all-toggle");
                                a.attr("data-auto-submit", "true");
                                a.attr("style", "margin:0;");
                            });
                            lbl.push_text("Show All Devices");
                        },
                    );
                    f.elem("label", &[("class", "pill"), ("style", "cursor:pointer;")], |lbl| {
                        lbl.void_with("input", |a| {
                            a.attr("type", "checkbox");
                            a.attr("name", "fold");
                            a.attr("value", "true");
                            a.bool_attr("checked", effective_fold);
                            a.attr("data-auto-submit", "true");
                            a.attr("style", "margin:0;");
                        });
                        lbl.push_text("Symmetry Folding (×N)");
                    });
                    f.void_elem(
                        "input",
                        &[
                            ("type", "text"),
                            ("name", "coi"),
                            ("list", "topo-nodes"),
                            ("value", coi),
                            ("placeholder", "CoI root device..."),
                            ("style", "width:165px;"),
                        ],
                    );
                    f.elem("datalist", &[("id", "topo-nodes")], |dl| {
                        for d in dropdown_devices {
                            dl.void_elem("option", &[("value", d)]);
                        }
                    });
                    f.elem("select", &[("name", "coi_hops"), ("aria-label", "CoI Hops")], |sel| {
                        for h in 1_usize..=3 {
                            let lbl = if h == 1 { "1 hop".to_string() } else { format!("{h} hops") };
                            sel.open_with("option", |o| {
                                o.attr("value", &h.to_string());
                                o.bool_attr("selected", coi_hops == h);
                            });
                            sel.push_text(&lbl);
                            sel.close("option");
                        }
                    });
                    f.text_elem("button", &[("type", "submit"), ("class", "btn-sm")], "Apply Projection");
                    if has_focus {
                        f.text_elem(
                            "a",
                            &[
                                ("class", "btn btn-ghost btn-sm"),
                                ("data-testid", "clear-focus-btn"),
                                ("href", &reset_topo_href),
                            ],
                            "Clear Focus",
                        );
                    }
                },
            );
            card.text_elem(
                "div",
                &[
                    ("id", "saved-cohorts-bar"),
                    ("data-testid", "saved-cohorts-bar"),
                    ("class", "saved-cohorts-bar"),
                    ("style", "display:none;"),
                ],
                "",
            );

            // Protocol Filter Bar
            if proto_counts.is_empty() && mgmt_count == 0 {
                if edges_empty {
                    card.elem("div", &[("class", "proto-filter-bar")], |bar| {
                        bar.text_elem("span", &[("class", "pill pill-warn")], "No edges in this semantic lens — try L3 / BGP & IGP or L1 / Interfaces");
                    });
                }
            } else {
                let mgmt_cls = if include_mgmt { "proto-chip" } else { "proto-chip is-off" };
                card.elem("div", &[("class", "proto-filter-bar"), ("data-testid", "protocol-filter-bar")], |bar| {
                    bar.text_elem("span", &[("class", "muted"), ("style", "font-size:11px;font-weight:600;")], "Layers:");
                    for (proto, count) in &proto_counts {
                        bar.text_elem(
                            "button",
                            &[("type", "button"), ("class", "proto-chip"), ("data-proto-toggle", proto)],
                            &format!("{} ({count})", proto.to_ascii_uppercase()),
                        );
                    }
                    bar.text_elem(
                        "a",
                        &[
                            ("href", &mgmt_toggle_href),
                            ("class", mgmt_cls),
                            ("data-testid", "mgmt-filter-chip"),
                            ("title", "Toggle Management / Out-of-Band plane links & pure-OOB devices"),
                        ],
                        &format!("Mgmt / OOB ({mgmt_count})"),
                    );
                });
            }

            // Auto-Folded Banner
            if auto_folded {
                card.elem(
                    "div",
                    &[
                        ("class", "epistemic-banner"),
                        ("data-testid", "large-fleet-banner"),
                        ("style", "margin-bottom:10px;"),
                    ],
                    |b| {
                        b.elem("div", &[("style", "display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;")], |row| {
                            row.elem("div", &[], |left| {
                                left.text_elem("strong", &[("style", "font-size:13px;")], "Showing folded fleet cohorts — click any cohort or press ⌘K to focus a device");
                                left.text_elem(
                                    "div",
                                    &[("class", "muted"), ("style", "font-size:12px;margin-top:2px;")],
                                    &format!(
                                        "{} devices auto-folded into {} compact cohort cards for instant canvas rendering.",
                                        format_count(total_snap_devices),
                                        format_count(visible_nodes_count)
                                    ),
                                );
                            });
                            row.elem("div", &[("style", "display:flex;align-items:center;gap:8px;flex-wrap:wrap;")], |right| {
                                right.text_elem("a", &[("class", "btn btn-ghost btn-sm"), ("data-testid", "show-all-devices-btn"), ("href", &show_all_href)], "Show All Devices");
                                right.text_elem("span", &[("class", "pill pill-accent mono")], &format!("Auto-Folded · {} devs", format_count(total_snap_devices)));
                            });
                        });
                    },
                );
            }

            // Reachability & Path Studio Smart Intent Bar (Preact Hydrated + SSR Skeleton)
            push_reachability_studio_host(
                card,
                "reachability-studio-host",
                data.query.reach_mode.as_deref().unwrap_or("trace"),
                data.query.reach_src.as_deref().unwrap_or(""),
                data.query.reach_dst.as_deref().unwrap_or(""),
            );

            // Canvas Stage
            card.elem(
                "div",
                &[
                    ("class", "canvas-stage"),
                    ("id", "viz-stage"),
                    ("data-render-mode", if use_canvas_default { "canvas" } else { "svg" }),
                    ("data-node-count", &visible_nodes_count.to_string()),
                ],
                |stage| {
                    stage.elem("div", &[("class", "canvas-toolbar"), ("data-testid", "canvas-toolbar")], |tb| {
                        tb.open_with("button", |a| {
                            a.attr("type", "button");
                            a.attr("id", "viz-renderer-toggle");
                            a.attr(
                                "class",
                                if use_canvas_default {
                                    "btn-ghost btn-sm is-active"
                                } else {
                                    "btn-ghost btn-sm"
                                },
                            );
                            a.attr("data-testid", "renderer-toggle");
                            a.attr("aria-pressed", if use_canvas_default { "true" } else { "false" });
                            if use_canvas_default {
                                a.attr("data-canvas-only", "true");
                                a.attr("aria-disabled", "true");
                                a.bool_attr("disabled", true);
                                a.attr(
                                    "title",
                                    "Canvas Only: inline SVG is omitted on large topologies (> 120 visible nodes or > 1,200 devices) for 60fps performance. Use the SVG export pill to download static SVG.",
                                );
                            } else {
                                a.attr(
                                    "title",
                                    "Switch between interactive SVG and hardware-accelerated HTML5 Canvas 2D renderer",
                                );
                            }
                        });
                        tb.push_text(if use_canvas_default { "Canvas (60fps)" } else { "SVG / Canvas" });
                        tb.close("button");
                        tb.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("id", "viz-density-toggle"),
                                ("class", "btn-ghost btn-sm"),
                                ("data-testid", "density-toggle"),
                                ("aria-pressed", "false"),
                                ("title", "Toggle Detailed / Compact node cards, subtitles, and interface badges"),
                            ],
                            "Detailed",
                        );
                        tb.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("id", "viz-labels-toggle"),
                                ("class", "btn-ghost btn-sm"),
                                ("data-testid", "labels-toggle"),
                                ("aria-pressed", "false"),
                                ("title", "Cycle label visibility: Auto (semantic zoom) → On (always show) → Off (hide all)"),
                            ],
                            "Labels: Auto",
                        );
                        tb.elem(
                            "label",
                            &[
                                ("class", "pill"),
                                ("style", "gap:4px;padding:2px 8px;font-size:11px;"),
                                ("title", "Edge bundling tightness (β = 0 straight lines → β = 1 strongly bundled curves)"),
                            ],
                            |lbl| {
                                lbl.push_text("β");
                                lbl.void_elem(
                                    "input",
                                    &[
                                        ("type", "range"),
                                        ("id", "viz-bundle-beta"),
                                        ("data-testid", "bundle-beta-slider"),
                                        ("aria-label", "Edge bundling beta"),
                                        ("min", "0"),
                                        ("max", "1"),
                                        ("step", "0.02"),
                                        ("value", "0.78"),
                                        ("style", "width:58px;margin:0;accent-color:var(--accent);"),
                                    ],
                                );
                                lbl.text_elem(
                                    "span",
                                    &[
                                        ("id", "viz-bundle-beta-val"),
                                        ("class", "mono"),
                                        ("style", "min-width:28px;text-align:right;font-size:10.5px;"),
                                    ],
                                    "0.78",
                                );
                            },
                        );
                        tb.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("id", "viz-physics-toggle"),
                                ("class", "btn-ghost btn-sm"),
                                ("data-testid", "physics-pin-toggle"),
                                ("aria-pressed", "false"),
                                ("title", "Pinned: static layout. Click to enable live force-directed spring physics."),
                            ],
                            "Physics: Pinned",
                        );
                        tb.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("id", "viz-leaf-fans-toggle"),
                                ("class", "btn-ghost btn-sm"),
                                ("data-testid", "condense-leaf-fans-toggle"),
                                ("aria-pressed", "false"),
                                ("title", "Collapse degree-1/2 access leaf fans sharing the same upstream hub into a compact satellite badge"),
                            ],
                            "Condense Leaf Fans",
                        );
                        tb.text_elem("button", &[("type", "button"), ("id", "viz-zoom-out"), ("class", "btn-ghost btn-sm"), ("title", "Zoom Out (-)")], "−");
                        tb.text_elem("span", &[("id", "viz-zoom-pct"), ("class", "mono muted"), ("style", "font-size:11.5px;min-width:40px;text-align:center;")], "100%");
                        tb.text_elem("button", &[("type", "button"), ("id", "viz-zoom-in"), ("class", "btn-ghost btn-sm"), ("title", "Zoom In (+)")], "+");
                        tb.text_elem("button", &[("type", "button"), ("id", "viz-fit"), ("class", "btn-ghost btn-sm"), ("title", "Fit to View (0)")], "Fit");
                        tb.text_elem("button", &[("type", "button"), ("id", "viz-reset"), ("class", "btn-ghost btn-sm"), ("title", "Reset Selection (Esc)")], "Reset");
                    });

                    stage.elem(
                        "div",
                        &[
                            ("id", "viz-svg-host"),
                            ("style", if use_canvas_default { "width:100%;height:100%;display:none;" } else { "width:100%;height:100%;" }),
                        ],
                        |h| h.push_raw(&svg_markup),
                    );
                    stage.text_elem(
                        "canvas",
                        &[
                            ("id", "viz-canvas"),
                            ("class", "viz-canvas"),
                            ("data-testid", "viz-canvas"),
                            ("style", if use_canvas_default { "display:block;" } else { "display:none;" }),
                        ],
                        "",
                    );
                    stage.elem("div", &[("class", "canvas-legend")], |leg| {
                        for (c, l) in [
                            ("#38bdf8", "BGP"),
                            ("#34d399", "OSPF"),
                            ("#a78bfa", "IS-IS"),
                            ("#60a5fa", "L3"),
                            ("#f59e0b", "STP"),
                            ("#c084fc", "VXLAN/EVPN"),
                            ("#f87171", "Down/Problem"),
                        ] {
                            leg.elem("span", &[("class", "legend-item")], |it| {
                                it.text_elem("span", &[("class", "legend-swatch"), ("style", &format!("background:{c};"))], "");
                                it.push_text(l);
                            });
                        }
                        for (c, l) in [("dot dot-ok", "Proven"), ("dot dot-warn", "Conditional"), ("dot dot-err", "Unverifiable")] {
                            leg.elem("span", &[("class", "legend-item")], |it| {
                                it.text_elem("span", &[("class", c)], "");
                                it.push_text(l);
                            });
                        }
                    });
                    stage.text_elem(
                        "div",
                        &[("class", "canvas-hint")],
                        "Two-finger scroll / drag: pan · Pinch / +/-: zoom · Click: inspect · Shift+Click: trace src→dst · Alt+Click: sever node/link · ⌘K: search",
                    );
                    stage.text_elem(
                        "div",
                        &[
                            ("class", "panel-resize-handle panel-resize-y"),
                            ("data-testid", "canvas-resize-handle"),
                            ("data-resize-key", "canvas_h"),
                            ("data-resize-target", "viz-stage"),
                            ("data-resize-axis", "y-bottom"),
                            ("data-resize-min", "340"),
                            ("data-resize-max", "1200"),
                            ("data-resize-default", "560"),
                            ("title", "Drag to resize canvas height · Double-click to reset"),
                        ],
                        "",
                    );
                },
            );

            card.text_elem("div", &[("id", "flow-timeline-host"), ("data-testid", "hop-timeline-host")], "");
        });

        // Bottom 2-Column Split: Relationships & Flow Playback + What-If Sandbox
        shell.elem(
            "div",
            &[
                ("class", "grid-2 resizable-split-2"),
                ("id", "topo-bottom-split"),
                ("data-split-key", "topo_split_cols"),
                ("data-split-default", "1fr 1fr"),
            ],
            |split| {
                split.elem("div", &[("class", "card")], |card| {
                    card.elem("div", &[("class", "card-header")], |hdr| {
                        hdr.elem("div", &[("style", "display:flex;align-items:center;gap:8px;flex-wrap:wrap;")], |l| {
                            l.text_elem("h3", &[], "Relationship Explorer & Flow Playback");
                            let problem_cnt = edges.iter().filter(|e| e.status.is_problem()).count();
                            if problem_cnt > 0 {
                                l.text_elem(
                                    "span",
                                    &[("class", "pill pill-err"), ("data-testid", "problem-links-pill")],
                                    &format!("⚠ {problem_cnt} problem link(s) floated first"),
                                );
                            }
                        });
                        hdr.void_elem(
                            "input",
                            &[
                                ("type", "text"),
                                ("data-table-filter", "rel-table"),
                                ("placeholder", "Filter links..."),
                                ("style", "width:170px;"),
                            ],
                        );
                    });

                    // Full 5-Tuple Trace & Policy Path Form
                    card.elem(
                        "form",
                        &[
                            ("id", "studio-trace-form"),
                            ("method", "get"),
                            ("action", "/"),
                            ("style", "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;align-items:center;"),
                        ],
                        |f| {
                            f.void_elem("input", &[("type", "hidden"), ("name", "snapshot"), ("value", &snap_id)]);
                            f.void_elem("input", &[("type", "hidden"), ("name", "tab"), ("value", "topology")]);
                            f.void_elem("input", &[("type", "hidden"), ("name", "lens"), ("value", &active_lens)]);
                            f.elem("select", &[("name", "trace_mode"), ("aria-label", "Trace Mode")], |s| {
                                s.text_elem("option", &[("value", "trace")], "Trace Flow");
                                s.text_elem("option", &[("value", "policy_path")], "Policy Path");
                            });
                            f.elem("select", &[("name", "trace_src_node"), ("aria-label", "Source Device")], |s| {
                                for d in dropdown_devices {
                                    s.text_elem("option", &[("value", d)], d);
                                }
                            });
                            f.void_elem("input", &[("type", "text"), ("name", "trace_src_ip"), ("placeholder", "src IP (10.1.0.1)"), ("style", "width:125px;")]);
                            f.void_elem("input", &[("type", "text"), ("name", "trace_dst_ip"), ("placeholder", "dst IP (198.51.100.1)"), ("style", "width:140px;")]);
                            f.elem("select", &[("name", "trace_protocol"), ("aria-label", "IP Protocol")], |s| {
                                s.text_elem("option", &[("value", "tcp")], "TCP");
                                s.text_elem("option", &[("value", "udp")], "UDP");
                                s.text_elem("option", &[("value", "icmp")], "ICMP");
                            });
                            f.void_elem("input", &[("type", "number"), ("name", "trace_dst_port"), ("placeholder", "dst port (443)"), ("min", "1"), ("max", "65535"), ("style", "width:96px;")]);
                            f.void_elem("input", &[("type", "text"), ("name", "trace_vrf"), ("placeholder", "VRF (default)"), ("style", "width:100px;")]);
                            f.text_elem("button", &[("type", "submit"), ("class", "btn-sm")], "⚡ Run");
                        },
                    );

                    card.elem("div", &[("class", "table-wrap"), ("style", "max-height:340px;")], |tw| {
                        tw.elem("table", &[("id", "rel-table"), ("data-sortable", "true")], |tbl| {
                            tbl.elem("thead", &[], |th| {
                                th.elem("tr", &[], |tr| {
                                    for col in ["Source", "Target", "Protocol", "Status", "Relationship"] {
                                        tr.text_elem("th", &[], col);
                                    }
                                });
                            });
                            tbl.elem("tbody", &[], |tb| {
                                for e in edges.iter().skip(edge_start).take(UI_PAGE_SIZE) {
                                    let is_prob = e.status.is_problem();
                                    let status_str = format!("{:?}", e.status).to_ascii_lowercase();
                                    let status_cls = verdict_pill_class(&status_str);
                                    let reason = e.metadata.get("problem_reason").map_or("", String::as_str);
                                    let detail_lbl = if reason.is_empty() {
                                        std::borrow::Cow::Borrowed(e.label.as_str())
                                    } else {
                                        std::borrow::Cow::Owned(format!("{} — {reason}", e.label))
                                    };
                                    tb.open_with("tr", |a| {
                                        if is_prob {
                                            a.attr("class", "is-problem-row");
                                        }
                                        a.attr("data-edge-row", &e.id);
                                        a.attr("data-problem", if is_prob { "true" } else { "false" });
                                    });
                                    tb.text_elem("td", &[("class", "mono")], &e.source);
                                    tb.text_elem("td", &[("class", "mono")], &e.target);
                                    tb.elem("td", &[], |td| td.text_elem("span", &[("class", "pill mono")], &e.protocol.to_ascii_uppercase()));
                                    tb.elem("td", &[], |td| td.text_elem("span", &[("class", status_cls)], &status_str));
                                    tb.text_elem("td", &[("class", "mono muted")], &detail_lbl);
                                    tb.close("tr");
                                }
                            });
                        });
                    });

                    if edge_pages > 1 || device_pages > 1 {
                        let prev_href = format!("{reset_topo_href}&page={}", current_page.saturating_sub(1).max(1));
                        let next_href = format!("{reset_topo_href}&page={}", (current_page + 1).min(edge_pages.max(device_pages)));
                        card.elem(
                            "div",
                            &[
                                ("style", "display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:10px;font-size:12px;"),
                                ("data-testid", "topology-pagination"),
                            ],
                            |pg| {
                                pg.text_elem(
                                    "span",
                                    &[("class", "muted mono")],
                                    &format!(
                                        "Page {current_page} · {} devices matched · {} relationships",
                                        format_count(total_matched_devices),
                                        format_count(total_edges)
                                    ),
                                );
                                pg.elem("div", &[("style", "display:flex;gap:6px;")], |btns| {
                                    btns.text_elem("a", &[("class", "btn btn-ghost btn-sm"), ("href", &prev_href)], "← Prev");
                                    btns.text_elem("a", &[("class", "btn btn-ghost btn-sm"), ("href", &next_href)], "Next →");
                                });
                            },
                        );
                    }
                });

                if can_mutate {
                    split.text_elem(
                        "div",
                        &[
                            ("class", "panel-resize-handle panel-resize-col"),
                            ("data-testid", "topo-split-resize"),
                            ("data-resize-grid", "topo-bottom-split"),
                            ("data-resize-col", "0"),
                            ("title", "Drag to resize columns · Double-click to reset"),
                        ],
                        "",
                    );
                    push_whatif_card(split, &snap_id, dropdown_devices, data.stage_result.as_ref());
                }
            },
        );
    });
}

fn push_whatif_card(
    out: &mut SafeHtml,
    snap_id: &str,
    devices: &[String],
    stage_result: Option<&(StageDiffResponse, StageRemediationResponse)>,
) {
    out.elem(
        "div",
        &[("class", "card"), ("data-testid", "whatif-sandbox")],
        |card| {
            card.elem("div", &[("class", "card-header")], |hdr| {
                hdr.text_elem("h3", &[], "What-If Sandbox (Ephemeral StagedNetwork)");
                hdr.text_elem("span", &[("class", "pill pill-purple")], "In-Memory");
            });
            card.elem(
                "form",
                &[
                    ("method", "post"),
                    ("action", "/ui/stage"),
                    ("style", "display:flex;flex-direction:column;gap:8px;"),
                ],
                |f| {
                    f.void_elem(
                        "input",
                        &[("type", "hidden"), ("name", "snapshot"), ("value", snap_id)],
                    );
                    f.elem("select", &[("name", "device")], |sel| {
                        for d in devices {
                            sel.text_elem("option", &[("value", d)], d);
                        }
                    });
                    f.text_elem(
                        "textarea",
                        &[
                            ("name", "cli_patch"),
                            ("rows", "4"),
                            ("class", "mono"),
                            ("placeholder", "interface GigabitEthernet0/0\n  shutdown"),
                        ],
                        "",
                    );
                    f.text_elem(
                        "button",
                        &[("type", "submit")],
                        "Simulate Change & Compute Remediation",
                    );
                },
            );
            if let Some((diff, rem)) = stage_result {
                let rem_txt = rem
                    .devices
                    .iter()
                    .map(|d| {
                        format!(
                            "! === {} Remediation ===\n{}\n\n! === {} Rollback ===\n{}",
                            d.device,
                            d.remediation_lines.join("\n"),
                            d.device,
                            d.rollback_lines.join("\n"),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n\n");
                card.elem("div", &[("data-testid", "whatif-diff-summary")], |sum| {
                    sum.elem("div", &[("class", "diff-summary")], |ds| {
                        push_diff_box(
                            ds,
                            "Changed Flows",
                            diff.changed_flow_count,
                            "diff-box",
                            "font-size:20px;",
                        );
                        push_diff_box(
                            ds,
                            "Regressions",
                            diff.dropped_count,
                            "diff-box is-reg",
                            "font-size:20px;color:var(--err);",
                        );
                        push_diff_box(
                            ds,
                            "New Exposures",
                            diff.added_count,
                            "diff-box is-exp",
                            "font-size:20px;color:var(--ok);",
                        );
                    });
                    sum.text_elem("pre", &[], &rem_txt);
                });
            }
        },
    );
}

fn push_reach_omnibox_and_presets(rbox: &mut SafeHtml, src_val: &str, dst_val: &str) {
    rbox.elem("div", &[("class", "reach-omnibox-row")], |orow| {
        orow.elem("div", &[("class", "reach-omni-field")], |src_f| {
            src_f.text_elem("label", &[], "From (Source)");
            src_f.void_elem(
                "input",
                &[
                    ("type", "text"),
                    ("class", "mono"),
                    ("data-testid", "reach-src-omnibox"),
                    ("value", src_val),
                    (
                        "placeholder",
                        "10.42.10.25 · 2001:db8::1 · fe80::1%Eth1 · ^dc-pci-.* · @vrf:CDE",
                    ),
                ],
            );
        });
        orow.text_elem(
            "span",
            &[
                ("class", "muted"),
                ("style", "align-self:center;margin-top:16px;"),
            ],
            "⇄",
        );
        orow.elem("div", &[("class", "reach-omni-field")], |dst_f| {
            dst_f.text_elem("label", &[], "To (Destination)");
            dst_f.void_elem(
                "input",
                &[
                    ("type", "text"),
                    ("class", "mono"),
                    ("data-testid", "reach-dst-omnibox"),
                    ("value", dst_val),
                    (
                        "placeholder",
                        "198.51.100.50 · 2001:db8:100::50 · fe80::2%Eth1 · Guest_WiFi",
                    ),
                ],
            );
        });
        orow.text_elem(
            "button",
            &[
                ("type", "button"),
                ("class", "btn"),
                ("data-testid", "reach-analyze-btn"),
                ("style", "align-self:center;margin-top:16px;"),
            ],
            "⚡ Trace Path",
        );
    });

    rbox.elem("div", &[("class", "reach-presets-row")], |prow| {
        prow.text_elem(
            "span",
            &[
                ("class", "muted"),
                ("style", "font-size:11px;font-weight:600;"),
            ],
            "Service:",
        );
        for lbl in [
            "HTTPS 443",
            "SSH 22",
            "DNS 53",
            "ICMPv4/v6 Ping",
            "ICMPv6 PMTUD",
            "BGP TCP/179",
            "Voice DSCP EF",
            "Any IPv4+IPv6",
        ] {
            prow.text_elem(
                "button",
                &[("type", "button"), ("class", "proto-chip")],
                lbl,
            );
        }
    });
}

fn push_reachability_studio_collapsed(host: &mut SafeHtml) {
    host.elem(
        "div",
        &[
            ("class", "reach-studio-box is-collapsed"),
            ("data-testid", "reachability-studio"),
        ],
        |rbox| {
            rbox.elem("div", &[("class", "reach-collapsed-bar")], |bar| {
                bar.text_elem(
                    "button",
                    &[
                        ("type", "button"),
                        ("class", "btn-ghost btn-sm"),
                        ("data-testid", "reach-studio-toggle"),
                        ("aria-expanded", "false"),
                        ("aria-controls", "reach-studio-body"),
                    ],
                    "⚡ Path Tracing & Verification ▸",
                );
                bar.text_elem(
                    "span",
                    &[("class", "reach-collapsed-hint")],
                    "Shift+Click two devices to trace · Alt+Click to simulate down",
                );
            });
        },
    );
}

pub(super) fn push_reachability_studio_host(
    out: &mut SafeHtml,
    host_id: &str,
    active_mode: &str,
    src_val: &str,
    dst_val: &str,
) {
    let expanded =
        !src_val.trim().is_empty() || !dst_val.trim().is_empty() || active_mode != "trace";
    out.elem(
        "div",
        &[
            ("id", host_id),
            ("data-testid", host_id),
            ("class", "reach-studio-host"),
        ],
        |host| {
            if !expanded {
                push_reachability_studio_collapsed(host);
                return;
            }
            host.elem(
                "div",
                &[
                    ("class", "reach-studio-box"),
                    ("data-testid", "reachability-studio"),
                ],
                |rbox| {
                    rbox.elem("div", &[("class", "reach-mode-row")], |mrow| {
                        mrow.elem(
                            "div",
                            &[
                                ("class", "lens-bar"),
                                ("role", "tablist"),
                                ("aria-label", "Reachability Mode"),
                            ],
                            |bar| {
                                for (slug, label) in [
                                    ("trace", "⚡ Concrete Packet Trace"),
                                    ("symbolic", "🛡 Symbolic All-Packets Proof"),
                                    (
                                        "control_plane_session",
                                        "🤝 Control-Plane Session Check (BGP)",
                                    ),
                                    ("what_if", "🔀 Failure / What-If Diff"),
                                ] {
                                    let cls = if slug == active_mode {
                                        "lens-pill active"
                                    } else {
                                        "lens-pill"
                                    };
                                    bar.text_elem(
                                        "button",
                                        &[
                                            ("type", "button"),
                                            ("class", cls),
                                            ("data-testid", &format!("reach-mode-{slug}")),
                                        ],
                                        label,
                                    );
                                }
                            },
                        );
                        mrow.text_elem(
                            "span",
                            &[("class", "pill pill-accent mono")],
                            "Dual-Stack (IPv4 + IPv6)",
                        );
                    });

                    push_reach_omnibox_and_presets(rbox, src_val, dst_val);

                    rbox.elem("div", &[("class", "reach-modifiers-row")], |mrow| {
                        for lbl in [
                            "Bidirectional Return",
                            "Verify IPv6 PMTUD",
                            "Bypass ACLs/Firewalls",
                            "+ Must Traverse...",
                            "+ Must Avoid...",
                            "+ Simulate Link/Node Down (Alt+Click)...",
                        ] {
                            mrow.text_elem("span", &[("class", "pill")], lbl);
                        }
                    });
                },
            );
        },
    );
}
