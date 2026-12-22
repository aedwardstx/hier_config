//! Structured `NeutralConfig` domain & value HTML renderers (zero raw-JSON leaks).

#![allow(clippy::cognitive_complexity)]

use super::{MAX_SSR_JSON_PREVIEW_BYTES, format_count, json_pretty_bounded};
use crate::html::escape_html;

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

pub(super) fn raw_json_details_html(label: &str, raw_json: &str) -> String {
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

pub(super) fn render_json_or_text_details(raw: &str, raw_label: &str) -> String {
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

pub(super) fn render_dormant_structures_ssr(neutral: &serde_json::Value, dev: &str) -> String {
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

fn render_specs_and_remaining(
    map: &serde_json::Map<String, serde_json::Value>,
    specs: &[(&str, &str, &str, Option<&str>)],
    extra_html: &str,
    extra_handled: &[&str],
) -> String {
    let mut out = String::new();
    for &(key, title, badge, tid) in specs {
        if let Some(val) = map.get(key).filter(|v| !is_empty_json_val(v)) {
            out.push_str(&render_ssr_card(
                title,
                badge,
                &render_structured_value(val, 0),
                tid,
            ));
        }
    }
    out.push_str(extra_html);
    let mut handled: Vec<&str> = specs.iter().map(|s| s.0).collect();
    handled.extend_from_slice(extra_handled);
    out.push_str(&render_remaining_keys_ssr(map, &handled));
    out
}

fn nac_policy_on_interface(
    iface: &serde_json::Value,
) -> Option<&serde_json::Map<String, serde_json::Value>> {
    iface
        .get("protocols")
        .and_then(|p| p.get("nac_policy"))
        .and_then(serde_json::Value::as_object)
        .filter(|m| !m.is_empty())
}

fn collect_nac_interfaces(
    neutral: &serde_json::Value,
) -> Vec<(&str, &serde_json::Map<String, serde_json::Value>)> {
    let Some(ifaces) = neutral
        .get("interfaces")
        .and_then(serde_json::Value::as_object)
    else {
        return Vec::new();
    };
    let mut out: Vec<(&str, &serde_json::Map<String, serde_json::Value>)> = ifaces
        .iter()
        .filter_map(|(name, iface)| nac_policy_on_interface(iface).map(|nac| (name.as_str(), nac)))
        .collect();
    out.sort_by_key(|(name, _)| *name);
    out
}

fn nac_role_names(neutral: &serde_json::Value) -> std::collections::BTreeSet<&str> {
    neutral
        .get("services")
        .and_then(|s| s.get("nac_user_roles"))
        .and_then(serde_json::Value::as_object)
        .map_or_default(|m| m.keys().map(String::as_str).collect())
}

fn nac_mode_summary_label(nac: &serde_json::Map<String, serde_json::Value>) -> String {
    let mut parts: Vec<String> = Vec::new();
    if nac
        .get("dot1x_enabled")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        parts.push("802.1X".to_string());
    }
    if nac.get("mab_enabled").and_then(serde_json::Value::as_bool) == Some(true) {
        parts.push("MAB".to_string());
    }
    if let Some(hm) = nac
        .get("host_mode")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    {
        parts.push(hm.to_string());
    }
    if parts.is_empty() {
        parts.push("NAC".to_string());
    }
    parts.join(" · ")
}

fn render_nac_policy_badges_ssr(
    nac: &serde_json::Map<String, serde_json::Value>,
    roles: &std::collections::BTreeSet<&str>,
    dev: &str,
) -> Vec<String> {
    let mut badges: Vec<String> = Vec::new();
    let dot1x = nac
        .get("dot1x_enabled")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    let mab = nac.get("mab_enabled").and_then(serde_json::Value::as_bool) == Some(true);
    if dot1x {
        badges.push("<span class=\"pill pill-ok mono\">802.1X</span>".to_string());
    }
    if mab {
        badges.push("<span class=\"pill pill-accent mono\">MAB</span>".to_string());
    }
    if !dot1x && !mab {
        badges.push("<span class=\"pill pill-purple mono\">NAC</span>".to_string());
    }
    if let Some(hm) = nac
        .get("host_mode")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    {
        badges.push(format!(
            "<span class=\"pill pill-purple mono\">{}</span>",
            escape_html(hm)
        ));
    }
    if let Some(pc) = nac
        .get("port_control")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    {
        badges.push(format!(
            "<span class=\"pill mono\">ctrl: {}</span>",
            escape_html(pc)
        ));
    }
    if let Some(v) = nac.get("auth_vlan").and_then(serde_json::Value::as_u64) {
        let s = v.to_string();
        badges.push(drill_chip_html(
            "vlan",
            &s,
            &format!("auth-vlan {s}"),
            "",
            dev,
        ));
    }
    if let Some(v) = nac.get("unauth_vlan").and_then(serde_json::Value::as_u64) {
        let s = v.to_string();
        badges.push(drill_chip_html(
            "vlan",
            &s,
            &format!("unauth-vlan {s}"),
            "",
            dev,
        ));
    }
    for action_key in ["critical_auth_action", "server_alive_action"] {
        if let Some(action) = nac
            .get(action_key)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty() && roles.contains(*s))
        {
            badges.push(drill_chip_html(
                "nac_user_role",
                action,
                &format!("role: {action}"),
                "pill-purple",
                dev,
            ));
        }
    }
    badges
}

fn render_nac_policy_kv_ssr(
    nac: &serde_json::Map<String, serde_json::Value>,
    roles: &std::collections::BTreeSet<&str>,
    dev: &str,
) -> String {
    let mut kv = String::new();
    for (k, v) in nac {
        if is_empty_json_val(v) {
            continue;
        }
        let val_html = match k.as_str() {
            "auth_vlan" | "unauth_vlan" => v.as_u64().map_or_else(
                || render_structured_value(v, 1),
                |vid| {
                    let s = vid.to_string();
                    drill_chip_html("vlan", &s, &format!("VLAN {s}"), "", dev)
                },
            ),
            "critical_auth_action" | "server_alive_action" => v.as_str().map_or_else(
                || render_structured_value(v, 1),
                |action| {
                    if roles.contains(action) {
                        drill_chip_html("nac_user_role", action, action, "pill-purple", dev)
                    } else {
                        format!("<span class=\"mono\">{}</span>", escape_html(action))
                    }
                },
            ),
            _ if k.ends_with("_secs") => v.as_u64().map_or_else(
                || render_structured_value(v, 1),
                |secs| format!("<span class=\"mono\">{secs}s</span>"),
            ),
            _ => render_structured_value(v, 1),
        };
        push_kv_row(&mut kv, k, &val_html);
    }
    format!("<div class=\"sv-kv\">{kv}</div>")
}

#[allow(clippy::too_many_lines)]
fn render_interfaces_domain_ssr(
    neutral: &serde_json::Value,
    map: &serde_json::Map<String, serde_json::Value>,
    dev: &str,
) -> String {
    use std::fmt::Write as _;
    let roles = nac_role_names(neutral);
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let mut rows = String::new();
    let mut nac_cards = String::new();
    let mut nac_count: usize = 0;

    for name in &keys {
        let iface = &map[*name];
        let enabled = iface
            .get("enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let st_pill = if enabled {
            "<span class=\"pill pill-ok\">up</span>"
        } else {
            "<span class=\"pill pill-err\">down</span>"
        };
        let l3 = iface.get("l3");
        let vrf_html = l3
            .and_then(|x| x.get("vrf"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || "<span class=\"muted\">default</span>".to_string(),
                |v| drill_chip_html("vrf", v, v, "", dev),
            );
        let mut ips: Vec<&str> = Vec::new();
        for addr_key in ["ipv4_addresses", "ipv6_addresses"] {
            if let Some(arr) = l3
                .and_then(|x| x.get(addr_key))
                .and_then(serde_json::Value::as_array)
            {
                ips.extend(arr.iter().filter_map(serde_json::Value::as_str));
            }
        }
        let ips_str = if ips.is_empty() {
            "—".to_string()
        } else {
            ips.join(", ")
        };

        let l2 = iface.get("l2");
        let mut vlan_parts: Vec<String> = Vec::new();
        if let Some(mode) = l2
            .and_then(|x| x.get("mode"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
        {
            vlan_parts.push(format!(
                "<span class=\"pill mono\">{}</span>",
                escape_html(mode)
            ));
        }
        if let Some(av) = l2
            .and_then(|x| x.get("access_vlan"))
            .and_then(serde_json::Value::as_u64)
        {
            let s = av.to_string();
            vlan_parts.push(drill_chip_html("vlan", &s, &format!("vlan {s}"), "", dev));
        }
        if let Some(nv) = l2
            .and_then(|x| x.get("native_vlan"))
            .and_then(serde_json::Value::as_u64)
        {
            let s = nv.to_string();
            vlan_parts.push(drill_chip_html("vlan", &s, &format!("native {s}"), "", dev));
        }
        let vlan_cell = if vlan_parts.is_empty() {
            "<span class=\"muted\">—</span>".to_string()
        } else {
            format!("<div class=\"sv-chips\">{}</div>", vlan_parts.join(""))
        };

        let mut pol_chips: Vec<String> = Vec::new();
        if let Some(sec) = iface.get("security") {
            for (k, pfx, cls) in [
                ("ingress_ipv4_acl", "in: ", "policy-chip-in"),
                ("egress_ipv4_acl", "out: ", "policy-chip-out"),
                ("ingress_ipv6_acl", "in6: ", "policy-chip-in"),
                ("egress_ipv6_acl", "out6: ", "policy-chip-out"),
            ] {
                if let Some(acl) = sec
                    .get(k)
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let kind = if k.contains("ipv6") {
                        "ipv6_acl"
                    } else {
                        "ipv4_acl"
                    };
                    pol_chips.push(drill_chip_html(kind, acl, &format!("{pfx}{acl}"), cls, dev));
                }
            }
        }
        if let Some(nac) = nac_policy_on_interface(iface) {
            nac_count += 1;
            pol_chips.extend(render_nac_policy_badges_ssr(nac, &roles, dev));
            let _ = write!(
                nac_cards,
                "<div class=\"sv-subcard\" data-testid=\"interface-nac-policy\"><div class=\"sv-subcard-head\">{} <span class=\"pill pill-purple mono\">{}</span></div>{}</div>",
                drill_chip_html("interface", name, name, "", dev),
                escape_html(&nac_mode_summary_label(nac)),
                render_nac_policy_kv_ssr(nac, &roles, dev),
            );
        }
        let pol_cell = if pol_chips.is_empty() {
            "<span class=\"muted\">—</span>".to_string()
        } else {
            format!("<div class=\"sv-chips\">{}</div>", pol_chips.join(""))
        };
        let desc = iface
            .get("description")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("—");

        let _ = write!(
            rows,
            "<tr class=\"drill-row\" data-drill-kind=\"interface\" data-drill-name=\"{}\" data-drill-device=\"{}\"><td class=\"mono\"><strong>{}</strong></td><td>{st_pill}</td><td>{vrf_html}</td><td class=\"mono\">{}</td><td>{vlan_cell}</td><td>{pol_cell}</td><td class=\"muted\">{}</td></tr>",
            escape_html(name),
            escape_html(dev),
            escape_html(name),
            escape_html(&ips_str),
            escape_html(desc),
        );
    }

    let badge = if nac_count > 0 {
        format!(
            "<span class=\"sv-chips\"><span class=\"pill pill-accent mono\">{} total</span><span class=\"pill pill-ok mono\">{nac_count} NAC</span></span>",
            keys.len()
        )
    } else {
        format!(
            "<span class=\"pill pill-accent mono\">{}</span>",
            keys.len()
        )
    };
    let mut out = render_ssr_card(
        "Interfaces",
        &badge,
        &render_ssr_table(
            &[
                "Interface",
                "Admin",
                "VRF",
                "IPv4 / IPv6",
                "VLAN / Trunk",
                "Policies & NAC",
                "Description",
            ],
            &rows,
        ),
        Some("interfaces-table"),
    );
    if nac_count > 0 {
        out.push_str(&render_ssr_card(
            "Per-Interface NAC / 802.1X Policies",
            &format!("<span class=\"pill pill-ok mono\">{nac_count} interface(s)</span>"),
            &format!("<div class=\"sv-list\">{nac_cards}</div>"),
            Some("interfaces-nac-policies"),
        ));
    }
    out
}

fn render_services_nac_card_ssr(
    neutral: &serde_json::Value,
    map: &serde_json::Map<String, serde_json::Value>,
    dev: &str,
) -> String {
    use std::fmt::Write as _;
    let nac_enabled = map
        .get("nac_global_enabled")
        .and_then(serde_json::Value::as_bool);
    let nac_roles = map
        .get("nac_user_roles")
        .and_then(serde_json::Value::as_object)
        .filter(|m| !m.is_empty());
    let nac_ifaces = collect_nac_interfaces(neutral);

    if nac_enabled.is_none() && nac_roles.is_none() && nac_ifaces.is_empty() {
        return String::new();
    }

    let mut badges = if nac_enabled == Some(true) {
        "<span class=\"pill pill-ok\">NAC Global: Enabled</span>".to_string()
    } else {
        "<span class=\"pill\">NAC Global: Disabled</span>".to_string()
    };
    if !nac_ifaces.is_empty() {
        let _ = write!(
            badges,
            " <span class=\"pill pill-accent mono\">{} NAC interface{}</span>",
            nac_ifaces.len(),
            if nac_ifaces.len() == 1 { "" } else { "s" }
        );
    }

    let mut body = if let Some(roles_map) = nac_roles {
        let mut role_keys: Vec<&String> = roles_map.keys().collect();
        role_keys.sort();
        let mut rows = String::new();
        for name in role_keys {
            let role = &roles_map[name];
            let vlan_html = role
                .get("vlan_id")
                .and_then(serde_json::Value::as_u64)
                .map_or_else(
                    || "<span class=\"muted\">—</span>".to_string(),
                    |v| {
                        let s = v.to_string();
                        drill_chip_html("vlan", &s, &format!("VLAN {s}"), "", dev)
                    },
                );
            let policy = role
                .get("policy")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("—");
            let reauth = role
                .get("reauth_period_secs")
                .and_then(serde_json::Value::as_u64)
                .map_or_else(|| "—".to_string(), |n| format!("{n}s"));
            let cached = role
                .get("cached_reauth_period_secs")
                .and_then(serde_json::Value::as_u64)
                .map_or_else(|| "—".to_string(), |n| format!("{n}s"));
            let _ = write!(
                rows,
                "<tr class=\"drill-row\" data-drill-kind=\"nac_user_role\" data-drill-name=\"{}\" data-drill-device=\"{}\"><td class=\"mono\"><strong>{}</strong></td><td>{vlan_html}</td><td class=\"mono\">{}</td><td class=\"mono\">{reauth}</td><td class=\"mono\">{cached}</td></tr>",
                escape_html(name),
                escape_html(dev),
                escape_html(name),
                escape_html(policy),
            );
        }
        render_ssr_table(
            &["Role Name", "VLAN", "Policy", "Reauth", "Cached Reauth"],
            &rows,
        )
    } else {
        "<div class=\"muted\" style=\"font-size:12px;\">No NAC user roles defined.</div>"
            .to_string()
    };

    if !nac_ifaces.is_empty() {
        let chips: Vec<String> = nac_ifaces
            .iter()
            .map(|(if_name, nac)| {
                let lbl = format!("{if_name} ({})", nac_mode_summary_label(nac));
                drill_chip_html("interface", if_name, &lbl, "", dev)
            })
            .collect();
        let _ = write!(
            body,
            "<div data-testid=\"services-nac-interfaces\" style=\"margin-top:10px;\"><div class=\"muted\" style=\"font-size:11.5px;font-weight:600;margin-bottom:4px;\">NAC-Enabled Interfaces ({})</div><div class=\"sv-chips\">{}</div></div>",
            nac_ifaces.len(),
            chips.join(""),
        );
    }

    render_ssr_card(
        "Network Access Control (NAC / 802.1X)",
        &badges,
        &body,
        Some("services-nac"),
    )
}

fn render_security_nac_banner_ssr(neutral: &serde_json::Value, dev: &str) -> String {
    use std::fmt::Write as _;
    let svc = neutral.get("services");
    let nac_global = svc
        .and_then(|s| s.get("nac_global_enabled"))
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    let roles = nac_role_names(neutral);
    let nac_ifaces = collect_nac_interfaces(neutral);

    if !nac_global && roles.is_empty() && nac_ifaces.is_empty() {
        return String::new();
    }

    let status_pill = if nac_global {
        "<span class=\"pill pill-ok\">NAC Global: Enabled</span>"
    } else {
        "<span class=\"pill\">NAC Global: Disabled</span>"
    };
    let badge = format!(
        "<span class=\"sv-chips\">{status_pill}<span class=\"pill pill-purple mono\">{} role{}</span><span class=\"pill pill-accent mono\">{} interface{}</span></span>",
        roles.len(),
        if roles.len() == 1 { "" } else { "s" },
        nac_ifaces.len(),
        if nac_ifaces.len() == 1 { "" } else { "s" },
    );
    let mut body = String::from(
        "<div class=\"sv-chips\" style=\"align-items:center;\"><button type=\"button\" class=\"drill-chip mono pill-accent\" data-nav-domain=\"services\" data-nav-scroll=\"services-nac\">Services → NAC ↗</button><button type=\"button\" class=\"drill-chip mono\" data-nav-domain=\"interfaces\">Interfaces ↗</button>",
    );
    for role in roles.iter().take(6) {
        body.push_str(&drill_chip_html(
            "nac_user_role",
            role,
            &format!("role: {role}"),
            "pill-purple",
            dev,
        ));
    }
    for (if_name, _) in nac_ifaces.iter().take(6) {
        body.push_str(&drill_chip_html("interface", if_name, if_name, "", dev));
    }
    let _ = write!(body, "</div>");
    render_ssr_card(
        "Network Access Control (NAC / 802.1X)",
        &badge,
        &body,
        Some("security-nac-banner"),
    )
}

#[allow(clippy::too_many_lines)]
pub(super) fn render_neutral_domain_ssr(
    neutral: &serde_json::Value,
    domain: &str,
    dev: &str,
) -> String {
    use std::fmt::Write as _;
    let data = neutral.get(domain);
    let Some(map) = data.and_then(serde_json::Value::as_object) else {
        if domain == "management" {
            return render_secrets_inventory_ssr(neutral);
        }
        if domain == "security" {
            return render_security_nac_banner_ssr(neutral, dev);
        }
        if domain == "services" {
            return render_services_nac_card_ssr(neutral, &serde_json::Map::new(), dev);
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
        "interfaces" => render_interfaces_domain_ssr(neutral, map, dev),
        "routing" => {
            const SPECS: &[(&str, &str, &str, Option<&str>)] = &[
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
            ];
            let mut extra = String::new();
            if let Some(bfds) = map
                .get("bfd_profiles")
                .and_then(serde_json::Value::as_object)
                .filter(|m| !m.is_empty())
            {
                let mut rows = String::new();
                for (name, prof) in bfds {
                    let t = prof.get("timers");
                    let u64_field = |k| {
                        t.and_then(|x| x.get(k))
                            .and_then(serde_json::Value::as_u64)
                            .map_or_else(|| "—".to_string(), |n| n.to_string())
                    };
                    let (tx, rx, mult) = (
                        u64_field("desired_min_tx_ms"),
                        u64_field("required_min_rx_ms"),
                        u64_field("detect_multiplier"),
                    );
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
                extra.push_str(&render_ssr_card(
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
                extra.push_str(&render_ssr_card(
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
                extra.push_str(&render_ssr_card(
                    "Multicast (PIM / IGMP / MSDP / MVPN / BIER)",
                    "<span class=\"pill pill-purple\">Multicast</span>",
                    &render_structured_value(mc, 0),
                    Some("routing-multicast"),
                ));
            }
            render_specs_and_remaining(
                map,
                SPECS,
                &extra,
                &["bfd_profiles", "track_objects", "multicast"],
            )
        }
        "switching" => render_specs_and_remaining(
            map,
            &[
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
            ],
            "",
            &[],
        ),
        "security" => {
            let mut out = render_security_nac_banner_ssr(neutral, dev);
            out.push_str(&render_specs_and_remaining(
                map,
                &[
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
                ],
                "",
                &[],
            ));
            out
        }
        "overlays" => render_specs_and_remaining(
            map,
            &[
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
            ],
            "",
            &[],
        ),
        "services" => {
            const SPECS: &[(&str, &str, &str, Option<&str>)] = &[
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
            ];
            let extra = render_services_nac_card_ssr(neutral, map, dev);
            render_specs_and_remaining(
                map,
                SPECS,
                &extra,
                &["nac_global_enabled", "nac_user_roles"],
            )
        }
        "management" => render_specs_and_remaining(
            map,
            &[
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
            ],
            &render_secrets_inventory_ssr(neutral),
            &[],
        ),
        _ => render_structured_value(&serde_json::Value::Object(map.clone()), 0),
    }
}

pub(super) fn domain_item_count(neutral: &serde_json::Value, slug: &str) -> usize {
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
    } else if slug == "security" && base == 0 {
        let has_nac = neutral
            .get("services")
            .and_then(|s| s.get("nac_global_enabled"))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
            || !nac_role_names(neutral).is_empty()
            || !collect_nac_interfaces(neutral).is_empty();
        usize::from(has_nac)
    } else if slug == "services" && base == 0 {
        collect_nac_interfaces(neutral).len()
    } else {
        base
    }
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
