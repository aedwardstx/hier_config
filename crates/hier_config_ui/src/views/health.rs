//! Fleet Health Dashboard tab SSR renderer.

use crate::html::SafeHtml;

use super::{
    MAX_SSR_HEALTH_COHORTS, MAX_SSR_HEALTH_MEMBERS_PER_COHORT, MAX_SSR_HEALTH_SNOWFLAKES,
    MAX_SSR_JSON_PREVIEW_BYTES, StudioPageData, UI_PAGE_SIZE, format_count, json_pretty_bounded,
    json_str, json_str_vec, push_empty_card, push_finding_block, push_kpi_card,
    push_paginate_json_script, push_pagination_bar, push_scan_progress, status_color,
};

fn extract_unknowns_items(val: &serde_json::Value) -> Vec<serde_json::Value> {
    if let Some(arr) = val.as_array() {
        return arr.clone();
    }
    if let Some(rows) = val.get("rows").and_then(serde_json::Value::as_array) {
        return rows
            .iter()
            .map(|r| r.get("values").cloned().unwrap_or_else(|| r.clone()))
            .collect();
    }
    Vec::new()
}

#[allow(clippy::too_many_lines)]
pub(super) fn push_health_section(out: &mut SafeHtml, data: &StudioPageData) {
    let Some(health) = &data.fleet_health else {
        push_empty_card(
            out,
            "Fleet Health Dashboard",
            "Load a snapshot to inspect Site Symmetry cohorts, Resiliency issues, Control-Plane Security, and Unknowns coverage.",
            None,
        );
        return;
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
    let unknowns_items = extract_unknowns_items(&health.unknowns_summary);
    let unknowns_count = unknowns_items.len();
    let unknowns_val = serde_json::Value::Array(unknowns_items);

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

    if is_lazy_overview {
        out.elem(
            "div",
            &[
                ("class", "epistemic-banner"),
                ("data-testid", "health-lazy-banner"),
                ("style", "margin-bottom:12px;"),
            ],
            |b| {
                b.elem("div", &[("style", "display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;")], |row| {
                    row.elem("div", &[], |left| {
                        left.text_elem("strong", &[("style", "font-size:13px;")], "Large-Fleet Health Overview (Streaming Scan Ready)");
                        left.text_elem(
                            "div",
                            &[("class", "muted"), ("style", "font-size:12px;margin-top:2px;")],
                            &format!(
                                "Showing instant site/role cohorts across {} devices. Run a bounded-RAM streaming scan (64-device parallel batches) to compute full-fleet Resiliency, Control-Plane Security, and Unknowns findings.",
                                format_count(total_devices)
                            ),
                        );
                    });
                    row.elem("div", &[("style", "display:flex;align-items:center;gap:8px;flex-wrap:wrap;")], |right| {
                        right.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("class", "btn-sm"),
                                ("id", "btn-scan-fleet-health"),
                                ("data-testid", "scan-fleet-health-btn"),
                                ("data-scan-kind", "fleet-health"),
                            ],
                            &format!("▶ Scan Full Fleet ({})", format_count(total_devices)),
                        );
                        right.text_elem(
                            "button",
                            &[
                                ("type", "button"),
                                ("class", "btn-ghost btn-sm"),
                                ("id", "btn-cancel-health-scan"),
                                ("style", "display:none;"),
                            ],
                            "Cancel",
                        );
                    });
                });
                push_scan_progress(b, "health", "margin-top:10px;", "Starting streaming scan...");
            },
        );
    }

    out.elem(
        "div",
        &[("class", "grid-kpi"), ("data-testid", "fleet-kpi-grid")],
        |g| {
            push_kpi_card(
                g,
                "Fleet Devices",
                &total_devices.to_string(),
                "Active snapshot inventory",
                None,
                "",
            );
            push_kpi_card(
                g,
                "Symmetry Cohorts",
                &cohort_count.to_string(),
                "Isomorphic site groups",
                None,
                "color:var(--accent);",
            );
            push_kpi_card(
                g,
                "Snowflakes",
                &snowflake_count.to_string(),
                "Structural drift outliers",
                None,
                status_color(snowflake_count, "color:var(--warn);"),
            );
            push_kpi_card(
                g,
                "Resiliency Issues",
                &resiliency_count.to_string(),
                "SPOF & redundancy checks",
                None,
                status_color(resiliency_count, "color:var(--err);"),
            );
            push_kpi_card(
                g,
                "Control-Plane Findings",
                &cp_count.to_string(),
                "BGP / OSPF / Auth posture",
                None,
                status_color(cp_count, "color:var(--warn);"),
            );
        },
    );

    out.elem("div", &[("class", "grid-2")], |grid| {
        grid.elem("div", &[("class", "card")], |card| {
            card.elem("div", &[("class", "card-header")], |hdr| {
                hdr.text_elem("h3", &[], "Site Symmetry & Snowflakes");
                hdr.elem("div", &[("style", "display:flex;gap:6px;align-items:center;")], |r| {
                    r.text_elem("span", &[("class", "pill pill-accent")], &format!("{cohort_count} cohorts · {snowflake_count} snowflakes"));
                    r.text_elem("a", &[("class", "btn btn-ghost btn-sm"), ("href", &folded_canvas_href)], "Open Folded Canvas");
                });
            });
            card.elem("div", &[("data-paginate-container", "health-cohorts")], |list| {
                for c in cohorts_raw.iter().take(MAX_SSR_HEALTH_COHORTS) {
                    let cid = json_str(c, "cohort_id", "cohort");
                    let canon = json_str(c, "canonical_site", cid);
                    let members = json_str_vec(c, "members");
                    let count = c
                        .get("member_count")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(members.len());
                    let shown = members.len().min(MAX_SSR_HEALTH_MEMBERS_PER_COHORT);
                    let hidden_in_payload = members.len().saturating_sub(shown);
                    let unhydrated_remaining = count.saturating_sub(members.len());
                    list.elem("div", &[("class", "cohort-card")], |cc| {
                        cc.elem("div", &[("style", "display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;")], |row| {
                            row.text_elem("strong", &[("class", "mono")], &format!("{canon} ({cid})"));
                            row.text_elem("span", &[("class", "pill pill-accent mono")], &format!("×{count}"));
                        });
                        cc.elem("div", &[("style", "display:flex;flex-wrap:wrap;gap:5px;align-items:center;")], |ml| {
                            for m in members.iter().take(shown) {
                                ml.text_elem("span", &[("class", "pill mono")], m);
                            }
                            if hidden_in_payload > 0 {
                                ml.elem("details", &[("style", "display:inline-block;")], |det| {
                                    det.text_elem(
                                        "summary",
                                        &[("class", "pill muted mono"), ("style", "cursor:pointer;")],
                                        &format!("+{hidden_in_payload} more"),
                                    );
                                    det.elem("div", &[("style", "display:flex;flex-wrap:wrap;gap:5px;margin-top:5px;")], |more| {
                                        for m in members.iter().skip(shown) {
                                            more.text_elem("span", &[("class", "pill mono")], m);
                                        }
                                    });
                                });
                            }
                            if unhydrated_remaining > 0 {
                                ml.text_elem(
                                    "span",
                                    &[("class", "pill muted mono")],
                                    &format!("+{unhydrated_remaining} more in inventory"),
                                );
                            }
                        });
                    });
                }
            });
            if cohort_count > UI_PAGE_SIZE {
                push_pagination_bar(card, "health-cohorts", cohort_count, UI_PAGE_SIZE, true);
                push_paginate_json_script(card, "health-cohorts", "cohorts", &cohorts_raw);
            }
            card.elem("div", &[("data-paginate-container", "health-snowflakes")], |list| {
                for sf in snowflakes_raw.iter().take(MAX_SSR_HEALTH_SNOWFLAKES) {
                    let site = json_str(sf, "site", "unknown");
                    let missing = json_str_vec(sf, "missing_features");
                    let extra = json_str_vec(sf, "extra_features");
                    list.elem("div", &[("class", "cohort-card is-snowflake")], |sc| {
                        sc.elem("div", &[("style", "display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;")], |row| {
                            row.text_elem("strong", &[("class", "mono")], &format!("❄ {site}"));
                            row.text_elem("span", &[("class", "pill pill-warn")], "Snowflake");
                        });
                        sc.elem("div", &[("class", "mono"), ("style", "font-size:11.5px;")], |diff| {
                            for m in missing {
                                diff.text_elem("div", &[("style", "color:var(--err);")], &format!("- {m}"));
                            }
                            for e in extra {
                                diff.text_elem("div", &[("style", "color:var(--ok);")], &format!("+ {e}"));
                            }
                        });
                    });
                }
            });
            if snowflake_count > UI_PAGE_SIZE {
                push_pagination_bar(card, "health-snowflakes", snowflake_count, UI_PAGE_SIZE, true);
                push_paginate_json_script(card, "health-snowflakes", "snowflakes", &snowflakes_raw);
            }
            card.elem("details", &[("style", "margin-top:10px;")], |det| {
                det.text_elem("summary", &[("class", "muted"), ("style", "cursor:pointer;font-size:12px;")], "Raw Symmetry JSON");
                det.text_elem("pre", &[("style", "max-height:280px;margin-top:6px;")], &cohorts_json);
            });
        });

        grid.elem("div", &[("class", "card")], |card| {
            card.elem("div", &[("class", "card-header")], |hdr| {
                hdr.text_elem("h3", &[], "Resiliency, Control-Plane Security & Unknowns");
                hdr.text_elem(
                    "span",
                    &[("class", "pill")],
                    &format!("{} total findings", resiliency_count + cp_count + unknowns_count),
                );
            });
            push_finding_block(
                card,
                "Resiliency Issues",
                resiliency_count,
                "✓ Zero resiliency issues detected",
                &health.resiliency_issues,
                "resiliency_issues",
                true,
            );
            push_finding_block(
                card,
                "Control-Plane Posture",
                cp_count,
                "✓ Zero control-plane security findings",
                &health.control_plane_findings,
                "control_plane_findings",
                true,
            );
            push_finding_block(
                card,
                "Unknowns",
                unknowns_count,
                "✓ Zero unknowns detected",
                &unknowns_val,
                "unknowns_summary",
                false,
            );
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::StudioQuery;
    use hier_config_runtime::{DatasetKind, Principal};
    use hier_config_server::{FleetHealthResponse, LazySnapshotStatsDto, SnapshotSummary};

    fn dummy_page_data(health: FleetHealthResponse) -> StudioPageData {
        StudioPageData {
            principal: Principal::local_default(false),
            read_only: false,
            diag_enabled: false,
            diag_count: 0,
            diag_log_path: None,
            query: StudioQuery::default(),
            snapshots: Vec::new(),
            catalog: Vec::new(),
            active_snapshot: Some(SnapshotSummary {
                id: "snap-scale".to_string(),
                kind: DatasetKind::DeclarativeScenario,
                name: "snap-scale".to_string(),
                description: None,
                devices: Vec::new(),
                host_count: 0,
                load_duration_ms: 1,
                preset_queries: Vec::new(),
                stats: LazySnapshotStatsDto {
                    total_devices: 524,
                    hydrated_devices: 524,
                    tier0_queries: 0,
                    tier1_queries: 0,
                    tier2_queries: 0,
                    tier3_queries: 0,
                },
                revision: 1,
            }),
            device_model: None,
            translation: None,
            question_result: None,
            graph: None,
            trace_summary: None,
            stage_result: None,
            fleet_health: Some(health),
            assertions: Vec::new(),
            banner: None,
        }
    }

    #[test]
    fn health_dashboard_paginates_all_five_large_lists_without_dead_end_truncation() {
        let cohorts: Vec<serde_json::Value> = (0..524)
            .map(|i| {
                let members: Vec<String> = if i == 0 {
                    (0..30).map(|m| format!("site0-dev-{m:02}")).collect()
                } else {
                    vec![format!("site{i}-dev-00")]
                };
                serde_json::json!({
                    "cohort_id": format!("cohort-{i:04}"),
                    "canonical_site": format!("site-{i:04}"),
                    "members": members,
                })
            })
            .collect();
        let snowflakes: Vec<serde_json::Value> = (0..150)
            .map(|i| {
                serde_json::json!({
                    "site": format!("snowflake-{i:04}"),
                    "missing_features": ["bfd"],
                    "extra_features": ["telnet"],
                })
            })
            .collect();
        let resiliency: Vec<serde_json::Value> = (0..524)
            .map(|i| {
                serde_json::json!({
                    "device": format!("edge-{i:04}"),
                    "issue": "single_uplink",
                })
            })
            .collect();
        let cp: Vec<serde_json::Value> = (0..120)
            .map(|i| {
                serde_json::json!({
                    "device": format!("core-{i:04}"),
                    "finding": "bgp_md5_missing",
                })
            })
            .collect();
        let unknowns_rows: Vec<serde_json::Value> = (0..135)
            .map(|i| {
                serde_json::json!({
                    "values": {
                        "device": format!("unk-{i:04}"),
                        "reason": "unmodeled_feature",
                    }
                })
            })
            .collect();

        let health = FleetHealthResponse {
            snapshot_id: "snap-scale".to_string(),
            symmetry: serde_json::json!({
                "cohorts": cohorts,
                "snowflakes": snowflakes,
            }),
            resiliency_issues: serde_json::Value::Array(resiliency),
            control_plane_findings: serde_json::Value::Array(cp),
            unknowns_summary: serde_json::json!({ "rows": unknowns_rows }),
            revision: 1,
        };

        let mut html = SafeHtml::new();
        push_health_section(&mut html, &dummy_page_data(health));
        let rendered = html.into_string();

        // Zero dead-end truncation from structured::render_structured_value
        assert!(!rendered.contains("more item(s)"));

        // All 5 sections emit pagination bars and full JSON sources
        for (key, total, pages) in [
            ("health-cohorts", "524", "6"),
            ("health-snowflakes", "150", "2"),
            ("health-resiliency_issues", "524", "6"),
            ("health-control_plane_findings", "120", "2"),
            ("health-unknowns_summary", "135", "2"),
        ] {
            assert!(
                rendered.contains(&format!("data-paginate-bar=\"{key}\"")),
                "missing pagination bar for {key}"
            );
            assert!(
                rendered.contains(&format!("data-paginate-source=\"{key}\"")),
                "missing JSON source for {key}"
            );
            assert!(
                rendered.contains(&format!("Showing 1\u{2013}100 of {total} · Page 1/{pages}")),
                "missing summary for {key}"
            );
        }

        // Tail items (unreachable under old 50 / 100 caps) are present in embedded JSON
        assert!(rendered.contains("cohort-0523"));
        assert!(rendered.contains("snowflake-0149"));
        assert!(rendered.contains("edge-0523"));
        assert!(rendered.contains("core-0119"));
        assert!(rendered.contains("unk-0134"));
        // All 30 members of cohort-0000 are reachable via <details>
        assert!(rendered.contains("site0-dev-29"));
    }
}
