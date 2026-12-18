//! Shared multi-vendor MPLS, `SR-MPLS`, `Flex-Algo`, `LDP`, `RSVP-TE`, `SR-TE`, and `TI-LFA`
//! lowering and lossless rendering helpers (`#10136`, `#9991`).

use std::net::{IpAddr, Ipv4Addr};

use hier_config_core::{NodeId, Tree};
use hier_config_ir::{
    ConsumedNodes, ExplicitPath, ExplicitPathHop, IsisInterfaceConfig, LabelBlock, LdpConfig,
    NeutralConfig, NeutralInterface, RenderError, RsvpPathOption, RsvpTeTunnel, SrAdjSid,
    SrCandidatePath, SrCandidatePathKind, SrExplicitSegment, SrOdnTemplate, SrPrefixSid,
    SrTePolicy, StructureId, StructureKind, TeMetricType, TiLfaConfig, TiLfaTiebreaker,
    TiLfaTiebreakerKind,
};

/// Parses a `prefix-sid` token slice (supporting `algorithm <id>`, `strict-spf`, `index`/`absolute`,
/// `explicit-null`, `no-php-flag`/`php-disable`, and `n-flag-clear`).
#[must_use]
pub fn parse_sr_prefix_sid_tokens(rest: &[&str]) -> Option<SrPrefixSid> {
    let mut idx = 0usize;
    let mut sid = SrPrefixSid::default();
    if rest.get(idx) == Some(&"algorithm")
        && let Some(alg) = rest.get(idx + 1).and_then(|s| s.parse::<u8>().ok())
    {
        sid.algorithm = Some(alg);
        if alg == 1 {
            sid.strict_spf = true;
        }
        idx += 2;
    } else if rest.get(idx) == Some(&"strict-spf") {
        sid.algorithm = Some(1);
        sid.strict_spf = true;
        idx += 1;
    }
    let kind = *rest.get(idx)?;
    if kind != "index" && kind != "absolute" {
        return None;
    }
    sid.is_absolute = kind == "absolute";
    sid.value = rest.get(idx + 1)?.parse::<u32>().ok()?;
    idx += 2;
    for &flag in rest.get(idx..).unwrap_or(&[]) {
        match flag {
            "explicit-null" => sid.explicit_null = true,
            "no-php-flag" | "php-disable" => sid.no_php = true,
            "n-flag-clear" => sid.n_flag_clear = true,
            _ => return None,
        }
    }
    Some(sid)
}

/// Formats an [`SrPrefixSid`] into canonical IOS-XR `prefix-sid ...` syntax.
#[must_use]
pub fn format_xr_prefix_sid(sid: &SrPrefixSid) -> String {
    let kind = if sid.is_absolute { "absolute" } else { "index" };
    let mut line = match sid.algorithm {
        None | Some(0) => format!("prefix-sid {kind} {}", sid.value),
        Some(1) if sid.strict_spf => format!("prefix-sid strict-spf {kind} {}", sid.value),
        Some(alg) => format!("prefix-sid algorithm {alg} {kind} {}", sid.value),
    };
    if sid.explicit_null {
        line.push_str(" explicit-null");
    }
    if sid.no_php {
        line.push_str(" no-php-flag");
    }
    if sid.n_flag_clear {
        line.push_str(" n-flag-clear");
    }
    line
}

/// Parses a `tiebreaker <kind> index <n>` clause into [`TiLfaTiebreaker`].
#[must_use]
pub fn parse_ti_lfa_tiebreaker(kind_tok: &str, idx_tok: &str) -> Option<TiLfaTiebreaker> {
    let kind = match kind_tok {
        "node-protecting" => TiLfaTiebreakerKind::NodeProtecting,
        "srlg-disjoint" => TiLfaTiebreakerKind::SrlgDisjoint,
        "lowest-backup-metric" => TiLfaTiebreakerKind::LowestBackupMetric,
        "linecard-disjoint" => TiLfaTiebreakerKind::LinecardDisjoint,
        _ => return None,
    };
    let index = idx_tok.parse::<u32>().ok()?;
    Some(TiLfaTiebreaker { kind, index })
}

/// Records a [`TiLfaTiebreaker`] onto an [`IsisInterfaceConfig`], keeping legacy
/// `frr_tiebreaker_node_protecting` synchronized.
pub fn record_isis_iface_tiebreaker(cfg: &mut IsisInterfaceConfig, tb: TiLfaTiebreaker) {
    cfg.frr_per_prefix = true;
    if tb.kind == TiLfaTiebreakerKind::NodeProtecting {
        cfg.frr_tiebreaker_node_protecting = Some(tb.index);
    }
    let tl = cfg.ti_lfa.get_or_insert_with(TiLfaConfig::default);
    if tb.kind == TiLfaTiebreakerKind::NodeProtecting {
        tl.node_protection = true;
    } else if tb.kind == TiLfaTiebreakerKind::SrlgDisjoint {
        tl.srlg_protection = true;
    }
    if let Some(existing) = tl.tiebreakers.iter_mut().find(|e| e.kind == tb.kind) {
        existing.index = tb.index;
    } else {
        tl.tiebreakers.push(tb);
    }
    tl.tiebreakers.sort_by_key(|t| t.index);
}

/// Lowers IOS-XR top-level MPLS, `segment-routing`, `performance-measurement`, `srlg`,
/// `mpls ldp`, `mpls traffic-eng`, `rsvp`, and `explicit-path` stanzas (`#10136`).
pub fn lower_xr_mpls_top_node(
    tree: &Tree,
    node_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) -> bool {
    if text == "segment-routing" {
        lower_xr_segment_routing(tree, node_id, model, consumed, canon_iface);
        return true;
    }
    if text == "performance-measurement" {
        lower_xr_perf_measurement(tree, node_id, model, consumed, canon_iface);
        return true;
    }
    if text == "srlg" {
        lower_xr_srlg(tree, node_id, model, consumed, canon_iface);
        return true;
    }
    if text == "mpls ldp" {
        lower_xr_mpls_ldp(tree, node_id, model, consumed, canon_iface);
        return true;
    }
    if text == "mpls traffic-eng" {
        lower_xr_mpls_te(tree, node_id, model, consumed, canon_iface);
        return true;
    }
    if text == "rsvp" {
        lower_xr_rsvp(tree, node_id, model, consumed, canon_iface);
        return true;
    }
    if let Some(name) = text.strip_prefix("explicit-path name ") {
        lower_xr_explicit_path(tree, node_id, name.trim(), model, consumed);
        return true;
    }
    false
}

/// Lowers an IOS-XR `interface tunnel-te<N>` stanza into [`RsvpTeTunnel`].
pub fn lower_xr_tunnel_te(
    tree: &Tree,
    node_id: NodeId,
    iface_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) -> bool {
    let mut tunnel = RsvpTeTunnel {
        name: iface_name.to_string(),
        destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        source_interface: None,
        bandwidth_kbps: None,
        setup_priority: 7,
        holding_priority: 7,
        metric_type: TeMetricType::Te,
        affinity_exclude_any: std::collections::BTreeSet::new(),
        affinity_include_any: std::collections::BTreeSet::new(),
        affinity_include_all: std::collections::BTreeSet::new(),
        cspf: true,
        fast_reroute: false,
        autoroute_announce: false,
        enabled: true,
        path_options: Vec::new(),
    };
    let mut has_dest = false;
    let mut all_ok = true;

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if lower_xr_tunnel_te_leaf(&child.text, &mut tunnel, &mut has_dest, canon_iface) {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }

    if has_dest {
        tunnel.path_options.sort_by_key(|p| p.priority);
        model.mpls_mut().rsvp_tunnels.push(tunnel);
        if all_ok {
            consumed.mark(node_id);
        }
        true
    } else {
        false
    }
}

fn lower_xr_tunnel_te_leaf(
    text: &str,
    tunnel: &mut RsvpTeTunnel,
    has_dest: &mut bool,
    canon_iface: fn(&str) -> String,
) -> bool {
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["ipv4", "unnumbered", src_if] => {
            tunnel.source_interface = Some(canon_iface(src_if));
            true
        }
        ["destination", ip_s] => ip_s.parse::<IpAddr>().is_ok_and(|ip| {
            tunnel.destination = ip;
            *has_dest = true;
            true
        }),
        ["signalled-bandwidth", bw_s] => bw_s.parse::<u64>().is_ok_and(|bw| {
            tunnel.bandwidth_kbps = Some(bw);
            true
        }),
        ["priority", sp_s, hp_s] => match (sp_s.parse::<u8>(), hp_s.parse::<u8>()) {
            (Ok(sp), Ok(hp)) => {
                tunnel.setup_priority = sp.min(7);
                tunnel.holding_priority = hp.min(7);
                true
            }
            _ => false,
        },
        ["autoroute", "announce"] => {
            tunnel.autoroute_announce = true;
            true
        }
        ["fast-reroute"] => {
            tunnel.fast_reroute = true;
            true
        }
        ["shutdown"] => {
            tunnel.enabled = false;
            true
        }
        ["path-option", prio_s, "explicit", "name", pname] => {
            prio_s.parse::<u32>().is_ok_and(|priority| {
                tunnel.path_options.push(RsvpPathOption {
                    priority,
                    explicit_path: Some((*pname).to_string()),
                });
                true
            })
        }
        ["path-option", prio_s, "dynamic"] => prio_s.parse::<u32>().is_ok_and(|priority| {
            tunnel.path_options.push(RsvpPathOption {
                priority,
                explicit_path: None,
            });
            true
        }),
        _ => false,
    }
}

fn ensure_iface<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut NeutralInterface {
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Interface, name));
    model
        .interfaces
        .entry(name.to_string())
        .or_insert_with(|| NeutralInterface::new(name.to_string()))
}

fn lower_xr_segment_routing(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) {
    let mut all_ok = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["global-block", low_s, high_s] => {
                if let (Ok(start), Ok(end)) = (low_s.parse::<u32>(), high_s.parse::<u32>()) {
                    model.mpls_mut().srgb = Some(LabelBlock::new(start, end));
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["local-block", low_s, high_s] => {
                if let (Ok(start), Ok(end)) = (low_s.parse::<u32>(), high_s.parse::<u32>()) {
                    model.mpls_mut().srlb = Some(LabelBlock::new(start, end));
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["adjacency-sid"] => {
                if !lower_xr_sr_adj_sid_block(tree, cid, model, consumed, canon_iface) {
                    all_ok = false;
                }
            }
            ["srv6"] => {
                if !crate::srv6_codecs::lower_xr_srv6_block(tree, cid, model, consumed) {
                    all_ok = false;
                }
            }
            ["traffic-eng"] => {
                if !lower_xr_sr_te_block(tree, cid, model, consumed) {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }
    if all_ok {
        consumed.mark(node_id);
    }
}

fn lower_xr_sr_adj_sid_block(
    tree: &Tree,
    block_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[block_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let Some(raw_if) = child.text.trim().strip_prefix("interface ") else {
            all_ok = false;
            continue;
        };
        let ifname = canon_iface(raw_if.trim());
        let mut if_ok = true;
        for af_id in tree.arena[cid].children.iter() {
            let Some(af_node) = tree.get(af_id) else {
                continue;
            };
            let af_line = af_node.text.trim();
            if af_line == "address-family ipv4 unicast" || af_line == "address-family ipv6 unicast"
            {
                let mut af_ok = true;
                for sid_id in tree.arena[af_id].children.iter() {
                    let Some(sid_node) = tree.get(sid_id) else {
                        continue;
                    };
                    let stoks: Vec<&str> = sid_node.text.split_whitespace().collect();
                    if let Some(adj_sid) = parse_xr_adj_sid_tokens(&stoks, af_line.contains("ipv6"))
                    {
                        ensure_iface(model, &ifname)
                            .mpls_mut()
                            .adj_sids
                            .push(adj_sid);
                        consumed.mark(sid_id);
                    } else {
                        af_ok = false;
                    }
                }
                if af_ok {
                    consumed.mark(af_id);
                } else {
                    if_ok = false;
                }
            } else {
                if_ok = false;
            }
        }
        if if_ok {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(block_id);
    }
    all_ok
}

fn parse_xr_adj_sid_tokens(toks: &[&str], is_v6: bool) -> Option<SrAdjSid> {
    let (kind, val_s, tail) = match toks {
        [
            "adjacency-sid",
            kind @ ("index" | "absolute"),
            val_s,
            tail @ ..,
        ] => (*kind, *val_s, tail),
        _ => return None,
    };
    let value = val_s.parse::<u32>().ok()?;
    let mut protected = true;
    for &t in tail {
        match t {
            "protected" => protected = true,
            "unprotected" | "backup-ineligible" => protected = false,
            _ => return None,
        }
    }
    Some(SrAdjSid {
        value,
        is_absolute: kind == "absolute",
        protected,
        address_family: if is_v6 {
            hier_config_ir::isis::IsisAddressFamily::Ipv6
        } else {
            hier_config_ir::isis::IsisAddressFamily::Ipv4
        },
        neighbor_ip: None,
    })
}

fn lower_xr_sr_te_block(
    tree: &Tree,
    te_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[te_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        let toks: Vec<&str> = line.split_whitespace().collect();
        match toks.as_slice() {
            ["maximum-sid-depth", n_s] => {
                if let Ok(n) = n_s.parse::<u8>() {
                    model.mpls_mut().maximum_sid_depth = Some(n);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["segment-list", "name", sl_name] | ["segment-list", sl_name] => {
                if !lower_xr_sr_segment_list(tree, cid, sl_name, model, consumed) {
                    all_ok = false;
                }
            }
            ["srv6-segment-list", name] => {
                if !crate::srv6_codecs::lower_xr_srv6_segment_list(tree, cid, name, model, consumed)
                {
                    all_ok = false;
                }
            }
            ["srv6-policy", name] => {
                if !crate::srv6_codecs::lower_xr_srv6_te_policy(tree, cid, name, model, consumed) {
                    all_ok = false;
                }
            }
            ["policy", pol_name] => {
                if !lower_xr_sr_policy(tree, cid, pol_name, model, consumed) {
                    all_ok = false;
                }
            }
            ["on-demand", "color", color_s] => {
                if let Ok(color) = color_s.parse::<u32>() {
                    if !lower_xr_sr_odn(tree, cid, color, model, consumed) {
                        all_ok = false;
                    }
                } else {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }
    if all_ok {
        consumed.mark(te_id);
    }
    all_ok
}

fn lower_xr_sr_segment_list(
    tree: &Tree,
    sl_id: NodeId,
    sl_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut segs = Vec::new();
    let mut all_ok = true;
    for cid in tree.arena[sl_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        let parsed = match toks.as_slice() {
            ["index", idx_s, "mpls", "label", lbl_s] => idx_s
                .parse::<u32>()
                .ok()
                .zip(lbl_s.parse::<u32>().ok())
                .map(|(index, label)| SrExplicitSegment::MplsLabel { index, label }),
            ["index", idx_s, "mpls", "adjacency", ip_s] => idx_s
                .parse::<u32>()
                .ok()
                .zip(ip_s.parse::<IpAddr>().ok())
                .map(|(index, address)| SrExplicitSegment::AdjacencyAddress { index, address }),
            ["index", idx_s, "address", "ipv4" | "ipv6", ip_s]
            | ["index", idx_s, "mpls", "node-sid", "ipv4" | "ipv6", ip_s] => idx_s
                .parse::<u32>()
                .ok()
                .zip(ip_s.parse::<IpAddr>().ok())
                .map(|(index, address)| SrExplicitSegment::NodeAddress { index, address }),
            _ => None,
        };
        if let Some(seg) = parsed {
            segs.push(seg);
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    model
        .mpls_mut()
        .sr_segment_lists
        .insert(sl_name.to_string(), segs);
    if all_ok {
        consumed.mark(sl_id);
    }
    all_ok
}

fn lower_xr_sr_policy(
    tree: &Tree,
    pol_id: NodeId,
    pol_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut color = 0u32;
    let mut endpoint: Option<IpAddr> = None;
    let mut binding_sid: Option<u32> = None;
    let mut autoroute_announce = false;
    let mut candidate_paths = Vec::new();
    let mut all_ok = true;

    for cid in tree.arena[pol_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["color", c_s, "end-point", "ipv4" | "ipv6", ep_s] => {
                if let (Ok(c), Ok(ep)) = (c_s.parse::<u32>(), ep_s.parse::<IpAddr>()) {
                    color = c;
                    endpoint = Some(ep);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["binding-sid", "mpls", lbl_s] => {
                if let Ok(lbl) = lbl_s.parse::<u32>() {
                    binding_sid = Some(lbl);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["autoroute", "announce"] => {
                autoroute_announce = true;
                consumed.mark(cid);
            }
            ["candidate-paths"] => {
                if !lower_xr_sr_candidate_paths(tree, cid, &mut candidate_paths, consumed) {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }

    if let Some(ep) = endpoint {
        model.mpls_mut().sr_policies.push(SrTePolicy {
            name: pol_name.to_string(),
            color,
            endpoint: ep,
            binding_sid,
            autoroute_announce,
            candidate_paths,
        });
        if all_ok {
            consumed.mark(pol_id);
        }
        all_ok
    } else {
        false
    }
}

fn lower_xr_sr_candidate_paths(
    tree: &Tree,
    cp_id: NodeId,
    out: &mut Vec<SrCandidatePath>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[cp_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        let ["preference", pref_s] = toks.as_slice() else {
            all_ok = false;
            continue;
        };
        let Ok(preference) = pref_s.parse::<u32>() else {
            all_ok = false;
            continue;
        };
        if !lower_xr_sr_preference_block(tree, cid, preference, out, consumed) {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(cp_id);
    }
    all_ok
}

fn lower_xr_sr_preference_block(
    tree: &Tree,
    cid: NodeId,
    preference: u32,
    out: &mut Vec<SrCandidatePath>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut pref_ok = true;
    let mut dynamic_metric = TeMetricType::Igp;
    let mut max_metric = None;
    let mut exclude_any = std::collections::BTreeSet::new();
    let mut include_any = std::collections::BTreeSet::new();
    let mut include_all = std::collections::BTreeSet::new();
    let mut is_dynamic = false;

    for scid in tree.arena[cid].children.iter() {
        let Some(sc) = tree.get(scid) else {
            continue;
        };
        let stoks: Vec<&str> = sc.text.split_whitespace().collect();
        match stoks.as_slice() {
            ["explicit", "segment-list", sl_name] => {
                out.push(SrCandidatePath {
                    preference,
                    kind: SrCandidatePathKind::Explicit {
                        segment_list: (*sl_name).to_string(),
                        weight: 1,
                    },
                });
                consumed.mark(scid);
            }
            ["explicit", "segment-list", sl_name, "weight", w_s] => {
                if let Ok(weight) = w_s.parse::<u32>() {
                    out.push(SrCandidatePath {
                        preference,
                        kind: SrCandidatePathKind::Explicit {
                            segment_list: (*sl_name).to_string(),
                            weight,
                        },
                    });
                    consumed.mark(scid);
                } else {
                    pref_ok = false;
                }
            }
            ["dynamic"] => {
                is_dynamic = true;
                if !lower_xr_sr_dynamic_block(
                    tree,
                    scid,
                    &mut dynamic_metric,
                    &mut max_metric,
                    consumed,
                ) {
                    pref_ok = false;
                }
            }
            ["constraints"] => {
                if !lower_xr_sr_constraints_block(
                    tree,
                    scid,
                    &mut exclude_any,
                    &mut include_any,
                    &mut include_all,
                    consumed,
                ) {
                    pref_ok = false;
                }
            }
            _ => pref_ok = false,
        }
    }
    if is_dynamic {
        out.push(SrCandidatePath {
            preference,
            kind: SrCandidatePathKind::Dynamic {
                metric_type: dynamic_metric,
                max_metric,
                affinity_exclude_any: exclude_any,
                affinity_include_any: include_any,
                affinity_include_all: include_all,
                disjoint_srlg: false,
            },
        });
    }
    if pref_ok {
        consumed.mark(cid);
    }
    pref_ok
}

fn lower_xr_sr_dynamic_block(
    tree: &Tree,
    dyn_id: NodeId,
    metric_type: &mut TeMetricType,
    max_metric: &mut Option<u64>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[dyn_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["metric", "type", mt] | ["metric", mt] => {
                if let Some(parsed) = TeMetricType::parse_token(mt) {
                    *metric_type = parsed;
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["metric", "margin", ..] => {
                consumed.mark(cid);
            }
            ["bounds", "cumulative", "type", _, v_s] => {
                if let Ok(v) = v_s.parse::<u64>() {
                    *max_metric = Some(v);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }
    if all_ok {
        consumed.mark(dyn_id);
    }
    all_ok
}

fn lower_xr_sr_constraints_block(
    tree: &Tree,
    c_id: NodeId,
    exclude_any: &mut std::collections::BTreeSet<String>,
    include_any: &mut std::collections::BTreeSet<String>,
    include_all: &mut std::collections::BTreeSet<String>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[c_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        if toks.as_slice() == ["affinity"] {
            let mut aff_ok = true;
            for aid in tree.arena[cid].children.iter() {
                if !lower_xr_sr_affinity_entry(
                    tree,
                    aid,
                    exclude_any,
                    include_any,
                    include_all,
                    consumed,
                ) {
                    aff_ok = false;
                }
            }
            if aff_ok {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(c_id);
    }
    all_ok
}

fn lower_xr_sr_affinity_entry(
    tree: &Tree,
    aid: NodeId,
    exclude_any: &mut std::collections::BTreeSet<String>,
    include_any: &mut std::collections::BTreeSet<String>,
    include_all: &mut std::collections::BTreeSet<String>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let Some(an) = tree.get(aid) else {
        return true;
    };
    let atoks: Vec<&str> = an.text.split_whitespace().collect();
    let ok = match atoks.as_slice() {
        ["exclude-any"] => lower_xr_affinity_names_block(tree, aid, exclude_any, consumed),
        ["include-any"] => lower_xr_affinity_names_block(tree, aid, include_any, consumed),
        ["include-all"] => lower_xr_affinity_names_block(tree, aid, include_all, consumed),
        ["exclude-any", "name", names @ ..] | ["exclude-any", names @ ..] if !names.is_empty() => {
            exclude_any.extend(names.iter().map(|&n| n.to_string()));
            true
        }
        ["include-any", "name", names @ ..] | ["include-any", names @ ..] if !names.is_empty() => {
            include_any.extend(names.iter().map(|&n| n.to_string()));
            true
        }
        ["include-all", "name", names @ ..] | ["include-all", names @ ..] if !names.is_empty() => {
            include_all.extend(names.iter().map(|&n| n.to_string()));
            true
        }
        _ => false,
    };
    if ok {
        consumed.mark(aid);
    }
    ok
}

fn lower_xr_affinity_names_block(
    tree: &Tree,
    parent_id: NodeId,
    target: &mut std::collections::BTreeSet<String>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut ok = true;
    for nid in tree.arena[parent_id].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
        match toks.as_slice() {
            ["name", names @ ..] if !names.is_empty() => {
                for &n in names {
                    target.insert(n.to_string());
                }
                consumed.mark(nid);
            }
            [single] => {
                target.insert((*single).to_string());
                consumed.mark(nid);
            }
            _ => ok = false,
        }
    }
    ok
}

fn lower_xr_rsvp(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) {
    let mut all_ok = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if let Some(raw_if) = child.text.strip_prefix("interface ") {
            let ifname = canon_iface(raw_if.trim());
            let mi = ensure_iface(model, &ifname).mpls_mut();
            mi.mpls_enabled = true;
            mi.rsvp_enabled = true;
            let mut if_ok = true;
            for scid in tree.arena[cid].children.iter() {
                let Some(sc) = tree.get(scid) else {
                    continue;
                };
                let toks: Vec<&str> = sc.text.split_whitespace().collect();
                match toks.as_slice() {
                    ["bandwidth", bw_s, ..] => {
                        if let Ok(bw) = bw_s.parse::<u64>() {
                            mi.rsvp_bandwidth_kbps = Some(bw);
                            consumed.mark(scid);
                        } else {
                            if_ok = false;
                        }
                    }
                    _ => if_ok = false,
                }
            }
            if if_ok {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(node_id);
    }
}

fn lower_xr_sr_odn(
    tree: &Tree,
    odn_id: NodeId,
    color: u32,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut tmpl = SrOdnTemplate {
        color,
        metric_type: TeMetricType::Igp,
        max_metric: None,
        affinity_exclude_any: std::collections::BTreeSet::new(),
        affinity_include_any: std::collections::BTreeSet::new(),
        affinity_include_all: std::collections::BTreeSet::new(),
        maximum_sid_depth: None,
    };
    let mut all_ok = true;
    for cid in tree.arena[odn_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["dynamic"] => {
                if !lower_xr_sr_dynamic_block(
                    tree,
                    cid,
                    &mut tmpl.metric_type,
                    &mut tmpl.max_metric,
                    consumed,
                ) {
                    all_ok = false;
                }
            }
            ["constraints"] => {
                if !lower_xr_sr_constraints_block(
                    tree,
                    cid,
                    &mut tmpl.affinity_exclude_any,
                    &mut tmpl.affinity_include_any,
                    &mut tmpl.affinity_include_all,
                    consumed,
                ) {
                    all_ok = false;
                }
            }
            ["maximum-sid-depth", n_s] => {
                if let Ok(n) = n_s.parse::<u8>() {
                    tmpl.maximum_sid_depth = Some(n);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }
    model.mpls_mut().sr_odn_colors.insert(color, tmpl);
    if all_ok {
        consumed.mark(odn_id);
    }
    all_ok
}

fn lower_xr_perf_measurement(
    tree: &Tree,
    pm_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) {
    let mut all_ok = true;
    for cid in tree.arena[pm_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let Some(raw_if) = child.text.trim().strip_prefix("interface ") else {
            all_ok = false;
            continue;
        };
        let ifname = canon_iface(raw_if.trim());
        let mut if_ok = true;
        for dm_id in tree.arena[cid].children.iter() {
            let Some(dm) = tree.get(dm_id) else {
                continue;
            };
            if dm.text.trim() == "delay-measurement" {
                let mut dm_ok = true;
                for leaf_id in tree.arena[dm_id].children.iter() {
                    let Some(leaf) = tree.get(leaf_id) else {
                        continue;
                    };
                    let ltoks: Vec<&str> = leaf.text.split_whitespace().collect();
                    if let ["advertise-delay", us_s] = ltoks.as_slice()
                        && let Ok(us) = us_s.parse::<u32>()
                    {
                        ensure_iface(model, &ifname).mpls_mut().delay_us = Some(us);
                        consumed.mark(leaf_id);
                    } else {
                        dm_ok = false;
                    }
                }
                if dm_ok {
                    consumed.mark(dm_id);
                } else {
                    if_ok = false;
                }
            } else {
                if_ok = false;
            }
        }
        if if_ok {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(pm_id);
    }
}

fn lower_xr_srlg(
    tree: &Tree,
    srlg_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) {
    let mut all_ok = true;
    for cid in tree.arena[srlg_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let Some(raw_if) = child.text.trim().strip_prefix("interface ") else {
            all_ok = false;
            continue;
        };
        let ifname = canon_iface(raw_if.trim());
        let mut if_ok = true;
        for lid in tree.arena[cid].children.iter() {
            let Some(leaf) = tree.get(lid) else {
                continue;
            };
            let ltoks: Vec<&str> = leaf.text.split_whitespace().collect();
            match ltoks.as_slice() {
                ["name" | "value", val] => {
                    ensure_iface(model, &ifname)
                        .mpls_mut()
                        .srlgs
                        .insert((*val).to_string());
                    consumed.mark(lid);
                }
                _ => if_ok = false,
            }
        }
        if if_ok {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(srlg_id);
    }
}

fn lower_xr_mpls_ldp(
    tree: &Tree,
    ldp_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) {
    let ldp = model.mpls_mut().ldp.get_or_insert_with(LdpConfig::default);
    ldp.enabled = true;
    let mut ldp_ifaces = Vec::new();
    let mut all_ok = true;

    for cid in tree.arena[ldp_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["router-id", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                    ldp.router_id = Some(ip);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["explicit-null"] => {
                ldp.explicit_null = true;
                consumed.mark(cid);
            }
            ["igp", "sync", "delay", secs_s] => {
                if let Ok(secs) = secs_s.parse::<u32>() {
                    ldp.igp_sync_delay_secs = Some(secs);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["interface", raw_if] => {
                let ifname = canon_iface(raw_if);
                ldp.interfaces.insert(ifname.clone());
                ldp_ifaces.push(ifname);
                consumed.mark(cid);
            }
            ["neighbor", ip_s, "targeted"] => {
                if let Ok(ip) = ip_s.parse::<IpAddr>() {
                    ldp.targeted_peers.insert(ip);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }
    for ifname in ldp_ifaces {
        let m = ensure_iface(model, &ifname).mpls_mut();
        m.mpls_enabled = true;
        m.ldp_enabled = Some(true);
    }
    if all_ok {
        consumed.mark(ldp_id);
    }
}

fn lower_xr_mpls_te(
    tree: &Tree,
    te_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) {
    let mut all_ok = true;
    for cid in tree.arena[te_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let Some(raw_if) = child.text.trim().strip_prefix("interface ") else {
            all_ok = false;
            continue;
        };
        let ifname = canon_iface(raw_if.trim());
        ensure_iface(model, &ifname).mpls_mut().te_enabled = true;
        ensure_iface(model, &ifname).mpls_mut().mpls_enabled = true;
        let mut if_ok = true;
        for lid in tree.arena[cid].children.iter() {
            let Some(leaf) = tree.get(lid) else {
                continue;
            };
            let ltoks: Vec<&str> = leaf.text.split_whitespace().collect();
            match ltoks.as_slice() {
                ["admin-weight", w_s] => {
                    if let Ok(w) = w_s.parse::<u32>() {
                        ensure_iface(model, &ifname).mpls_mut().te_metric = Some(w);
                        consumed.mark(lid);
                    } else {
                        if_ok = false;
                    }
                }
                ["attribute-names", names @ ..] if !names.is_empty() => {
                    let m = ensure_iface(model, &ifname).mpls_mut();
                    for &n in names {
                        m.affinities.insert(n.to_string());
                    }
                    consumed.mark(lid);
                }
                _ => if_ok = false,
            }
        }
        if if_ok {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(te_id);
    }
}

fn lower_xr_explicit_path(
    tree: &Tree,
    ep_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut hops = Vec::new();
    let mut all_ok = true;
    for cid in tree.arena[ep_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        let parsed = match toks.as_slice() {
            [
                "index",
                idx_s,
                "next-address",
                "strict",
                "ipv4",
                "unicast",
                ip_s,
            ]
            | ["index", idx_s, "next-address", "strict", ip_s]
            | ["index", idx_s, "next-address", "ipv4", "unicast", ip_s]
            | ["index", idx_s, "next-address", ip_s] => idx_s
                .parse::<u32>()
                .ok()
                .zip(ip_s.parse::<IpAddr>().ok())
                .map(|(index, target)| ExplicitPathHop {
                    index,
                    target,
                    strict: true,
                }),
            [
                "index",
                idx_s,
                "next-address",
                "loose",
                "ipv4",
                "unicast",
                ip_s,
            ]
            | ["index", idx_s, "next-address", "loose", ip_s] => idx_s
                .parse::<u32>()
                .ok()
                .zip(ip_s.parse::<IpAddr>().ok())
                .map(|(index, target)| ExplicitPathHop {
                    index,
                    target,
                    strict: false,
                }),
            _ => None,
        };
        if let Some(hop) = parsed {
            hops.push(hop);
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    hops.sort_by_key(|h| h.index);
    model.mpls_mut().explicit_paths.insert(
        name.to_string(),
        ExplicitPath {
            name: name.to_string(),
            hops,
        },
    );
    if all_ok {
        consumed.mark(ep_id);
    }
}

/// Emits IOS-XR global `segment-routing`, `performance-measurement`, `srlg`, `mpls ldp`,
/// `mpls traffic-eng`, `explicit-path`, and `interface tunnel-te` stanzas losslessly.
///
/// # Errors
///
/// Returns [`RenderError`] if inserting a child node into `tree` fails.
pub fn emit_xr_mpls_config(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    emit_xr_perf_measurement_and_srlg(tree, model)?;
    crate::srv6_codecs::emit_xr_srv6_config(tree, model)?;
    let Some(mpls) = model.mpls.as_deref() else {
        return Ok(());
    };
    emit_xr_segment_routing_section(tree, model, mpls)?;
    emit_xr_ldp_and_te_sections(tree, model, mpls)?;
    emit_xr_explicit_paths_and_tunnels(tree, mpls)?;
    Ok(())
}

fn emit_xr_perf_measurement_and_srlg(
    tree: &mut Tree,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let pm_ifaces: Vec<(&str, u32)> = model
        .interfaces
        .iter()
        .filter_map(|(name, iface)| {
            iface
                .mpls
                .as_deref()
                .and_then(|m| m.delay_us)
                .map(|d| (name.as_str(), d))
        })
        .collect();
    if !pm_ifaces.is_empty() {
        let pm_id = tree.add_child(tree.root, "performance-measurement", false, false)?;
        for (ifname, delay_us) in pm_ifaces {
            let if_id = tree.add_child(pm_id, &format!("interface {ifname}"), false, false)?;
            let dm_id = tree.add_child(if_id, "delay-measurement", false, false)?;
            tree.add_child(dm_id, &format!("advertise-delay {delay_us}"), false, false)?;
        }
    }

    let srlg_ifaces: Vec<(&str, &std::collections::BTreeSet<String>)> = model
        .interfaces
        .iter()
        .filter_map(|(name, iface)| {
            iface
                .mpls
                .as_deref()
                .filter(|m| !m.srlgs.is_empty())
                .map(|m| (name.as_str(), &m.srlgs))
        })
        .collect();
    if !srlg_ifaces.is_empty() {
        let srlg_id = tree.add_child(tree.root, "srlg", false, false)?;
        for (ifname, srlgs) in srlg_ifaces {
            let if_id = tree.add_child(srlg_id, &format!("interface {ifname}"), false, false)?;
            for srlg in srlgs {
                let line = if srlg.chars().all(|c| c.is_ascii_digit()) {
                    format!("value {srlg}")
                } else {
                    format!("name {srlg}")
                };
                tree.add_child(if_id, &line, false, false)?;
            }
        }
    }
    Ok(())
}

fn emit_xr_segment_routing_section(
    tree: &mut Tree,
    model: &NeutralConfig,
    mpls: &hier_config_ir::MplsConfig,
) -> Result<(), RenderError> {
    let has_adj = model
        .interfaces
        .values()
        .any(|i| i.mpls.as_deref().is_some_and(|m| !m.adj_sids.is_empty()));
    let has_te = mpls.maximum_sid_depth.is_some()
        || !mpls.sr_segment_lists.is_empty()
        || !mpls.sr_policies.is_empty()
        || !mpls.sr_odn_colors.is_empty();
    if mpls.srgb.is_none() && mpls.srlb.is_none() && !has_adj && !has_te {
        return Ok(());
    }
    let sr_id = tree.add_child(tree.root, "segment-routing", false, false)?;
    if let Some(srgb) = mpls.srgb {
        tree.add_child(
            sr_id,
            &format!("global-block {} {}", srgb.start, srgb.end),
            false,
            false,
        )?;
    }
    if let Some(srlb) = mpls.srlb {
        tree.add_child(
            sr_id,
            &format!("local-block {} {}", srlb.start, srlb.end),
            false,
            false,
        )?;
    }
    if has_adj {
        let adj_id = tree.add_child(sr_id, "adjacency-sid", false, false)?;
        for (ifname, iface) in &model.interfaces {
            let Some(m) = iface.mpls.as_deref().filter(|m| !m.adj_sids.is_empty()) else {
                continue;
            };
            let if_id = tree.add_child(adj_id, &format!("interface {ifname}"), false, false)?;
            let af_id = tree.add_child(if_id, "address-family ipv4 unicast", false, false)?;
            for sid in &m.adj_sids {
                let kind = if sid.is_absolute { "absolute" } else { "index" };
                let suffix = if sid.protected { "" } else { " unprotected" };
                tree.add_child(
                    af_id,
                    &format!("adjacency-sid {kind} {}{suffix}", sid.value),
                    false,
                    false,
                )?;
            }
        }
    }
    if has_te {
        emit_xr_sr_te_section(tree, sr_id, mpls)?;
    }
    Ok(())
}

fn emit_xr_sr_te_section(
    tree: &mut Tree,
    sr_id: NodeId,
    mpls: &hier_config_ir::MplsConfig,
) -> Result<(), RenderError> {
    let te_id = tree.add_child(sr_id, "traffic-eng", false, false)?;
    if let Some(msd) = mpls.maximum_sid_depth {
        tree.add_child(te_id, &format!("maximum-sid-depth {msd}"), false, false)?;
    }
    emit_xr_sr_segment_lists(tree, te_id, mpls)?;
    emit_xr_sr_policies(tree, te_id, mpls)?;
    emit_xr_sr_odn_colors(tree, te_id, mpls)?;
    Ok(())
}

fn emit_xr_sr_segment_lists(
    tree: &mut Tree,
    te_id: NodeId,
    mpls: &hier_config_ir::MplsConfig,
) -> Result<(), RenderError> {
    for (sl_name, segs) in &mpls.sr_segment_lists {
        let list_node =
            tree.add_child(te_id, &format!("segment-list name {sl_name}"), false, false)?;
        for seg in segs {
            let line = match seg {
                SrExplicitSegment::MplsLabel { index, label } => {
                    format!("index {index} mpls label {label}")
                }
                SrExplicitSegment::AdjacencyAddress { index, address } => {
                    format!("index {index} mpls adjacency {address}")
                }
                SrExplicitSegment::NodeAddress { index, address } => {
                    let fam = if address.is_ipv6() { "ipv6" } else { "ipv4" };
                    format!("index {index} address {fam} {address}")
                }
            };
            tree.add_child(list_node, &line, false, false)?;
        }
    }
    Ok(())
}

fn emit_xr_sr_policies(
    tree: &mut Tree,
    te_id: NodeId,
    mpls: &hier_config_ir::MplsConfig,
) -> Result<(), RenderError> {
    for pol in &mpls.sr_policies {
        let pol_node = tree.add_child(te_id, &format!("policy {}", pol.name), false, false)?;
        let fam = if pol.endpoint.is_ipv6() {
            "ipv6"
        } else {
            "ipv4"
        };
        tree.add_child(
            pol_node,
            &format!("color {} end-point {fam} {}", pol.color, pol.endpoint),
            false,
            false,
        )?;
        if let Some(bsid) = pol.binding_sid {
            tree.add_child(pol_node, &format!("binding-sid mpls {bsid}"), false, false)?;
        }
        if pol.autoroute_announce {
            tree.add_child(pol_node, "autoroute announce", false, false)?;
        }
        if !pol.candidate_paths.is_empty() {
            let cp_node = tree.add_child(pol_node, "candidate-paths", false, false)?;
            for cp in &pol.candidate_paths {
                let pref_node = tree.add_child(
                    cp_node,
                    &format!("preference {}", cp.preference),
                    false,
                    false,
                )?;
                match &cp.kind {
                    SrCandidatePathKind::Explicit {
                        segment_list,
                        weight,
                    } => {
                        let line = if *weight == 1 {
                            format!("explicit segment-list {segment_list}")
                        } else {
                            format!("explicit segment-list {segment_list} weight {weight}")
                        };
                        tree.add_child(pref_node, &line, false, false)?;
                    }
                    SrCandidatePathKind::Dynamic {
                        metric_type,
                        affinity_exclude_any,
                        affinity_include_any,
                        affinity_include_all,
                        ..
                    } => {
                        let dyn_node = tree.add_child(pref_node, "dynamic", false, false)?;
                        tree.add_child(
                            dyn_node,
                            &format!("metric type {}", metric_type.as_str()),
                            false,
                            false,
                        )?;
                        emit_xr_sr_constraints(
                            tree,
                            pref_node,
                            affinity_exclude_any,
                            affinity_include_any,
                            affinity_include_all,
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn emit_xr_sr_odn_colors(
    tree: &mut Tree,
    te_id: NodeId,
    mpls: &hier_config_ir::MplsConfig,
) -> Result<(), RenderError> {
    for tmpl in mpls.sr_odn_colors.values() {
        let odn_node = tree.add_child(
            te_id,
            &format!("on-demand color {}", tmpl.color),
            false,
            false,
        )?;
        let dyn_node = tree.add_child(odn_node, "dynamic", false, false)?;
        tree.add_child(
            dyn_node,
            &format!("metric type {}", tmpl.metric_type.as_str()),
            false,
            false,
        )?;
        emit_xr_sr_constraints(
            tree,
            odn_node,
            &tmpl.affinity_exclude_any,
            &tmpl.affinity_include_any,
            &tmpl.affinity_include_all,
        )?;
        if let Some(msd) = tmpl.maximum_sid_depth {
            tree.add_child(odn_node, &format!("maximum-sid-depth {msd}"), false, false)?;
        }
    }
    Ok(())
}

fn emit_xr_sr_constraints(
    tree: &mut Tree,
    parent_id: NodeId,
    exclude_any: &std::collections::BTreeSet<String>,
    include_any: &std::collections::BTreeSet<String>,
    include_all: &std::collections::BTreeSet<String>,
) -> Result<(), RenderError> {
    if exclude_any.is_empty() && include_any.is_empty() && include_all.is_empty() {
        return Ok(());
    }
    let c_id = tree.add_child(parent_id, "constraints", false, false)?;
    let a_id = tree.add_child(c_id, "affinity", false, false)?;
    for n in exclude_any {
        tree.add_child(a_id, &format!("exclude-any name {n}"), false, false)?;
    }
    for n in include_any {
        tree.add_child(a_id, &format!("include-any name {n}"), false, false)?;
    }
    for n in include_all {
        tree.add_child(a_id, &format!("include-all name {n}"), false, false)?;
    }
    Ok(())
}

fn emit_xr_ldp_and_te_sections(
    tree: &mut Tree,
    model: &NeutralConfig,
    mpls: &hier_config_ir::MplsConfig,
) -> Result<(), RenderError> {
    if let Some(ldp) = &mpls.ldp
        && ldp.enabled
    {
        let ldp_id = tree.add_child(tree.root, "mpls ldp", false, false)?;
        if let Some(rid) = ldp.router_id {
            tree.add_child(ldp_id, &format!("router-id {rid}"), false, false)?;
        }
        if ldp.explicit_null {
            tree.add_child(ldp_id, "explicit-null", false, false)?;
        }
        if let Some(delay) = ldp.igp_sync_delay_secs {
            tree.add_child(ldp_id, &format!("igp sync delay {delay}"), false, false)?;
        }
        for ifname in &ldp.interfaces {
            tree.add_child(ldp_id, &format!("interface {ifname}"), false, false)?;
        }
        for peer in &ldp.targeted_peers {
            tree.add_child(ldp_id, &format!("neighbor {peer} targeted"), false, false)?;
        }
    }

    let te_ifaces: Vec<(&str, &hier_config_ir::MplsInterfaceConfig)> = model
        .interfaces
        .iter()
        .filter_map(|(name, iface)| {
            iface
                .mpls
                .as_deref()
                .filter(|m| m.te_enabled || m.te_metric.is_some() || !m.affinities.is_empty())
                .map(|m| (name.as_str(), m))
        })
        .collect();
    if !te_ifaces.is_empty() {
        let te_id = tree.add_child(tree.root, "mpls traffic-eng", false, false)?;
        for (ifname, m) in te_ifaces {
            let if_id = tree.add_child(te_id, &format!("interface {ifname}"), false, false)?;
            if let Some(w) = m.te_metric {
                tree.add_child(if_id, &format!("admin-weight {w}"), false, false)?;
            }
            if !m.affinities.is_empty() {
                let joined: Vec<&str> = m.affinities.iter().map(String::as_str).collect();
                tree.add_child(
                    if_id,
                    &format!("attribute-names {}", joined.join(" ")),
                    false,
                    false,
                )?;
            }
        }
    }
    Ok(())
}

fn emit_xr_explicit_paths_and_tunnels(
    tree: &mut Tree,
    mpls: &hier_config_ir::MplsConfig,
) -> Result<(), RenderError> {
    for ep in mpls.explicit_paths.values() {
        let ep_id = tree.add_child(
            tree.root,
            &format!("explicit-path name {}", ep.name),
            false,
            false,
        )?;
        for hop in &ep.hops {
            let mode = if hop.strict { "strict" } else { "loose" };
            tree.add_child(
                ep_id,
                &format!("index {} next-address {mode} {}", hop.index, hop.target),
                false,
                false,
            )?;
        }
    }
    for tun in &mpls.rsvp_tunnels {
        let tid = tree.add_child(tree.root, &format!("interface {}", tun.name), false, false)?;
        if let Some(src) = &tun.source_interface {
            tree.add_child(tid, &format!("ipv4 unnumbered {src}"), false, false)?;
        }
        tree.add_child(
            tid,
            &format!("destination {}", tun.destination),
            false,
            false,
        )?;
        if let Some(bw) = tun.bandwidth_kbps {
            tree.add_child(tid, &format!("signalled-bandwidth {bw}"), false, false)?;
        }
        if tun.setup_priority != 7 || tun.holding_priority != 7 {
            tree.add_child(
                tid,
                &format!("priority {} {}", tun.setup_priority, tun.holding_priority),
                false,
                false,
            )?;
        }
        if tun.autoroute_announce {
            tree.add_child(tid, "autoroute announce", false, false)?;
        }
        if tun.fast_reroute {
            tree.add_child(tid, "fast-reroute", false, false)?;
        }
        if !tun.enabled {
            tree.add_child(tid, "shutdown", false, false)?;
        }
        for po in &tun.path_options {
            let line = match &po.explicit_path {
                Some(ep) => format!("path-option {} explicit name {ep}", po.priority),
                None => format!("path-option {} dynamic", po.priority),
            };
            tree.add_child(tid, &line, false, false)?;
        }
    }
    Ok(())
}

/// Lowers Cisco IOS / IOS-XE and Arista EOS global MPLS / `LDP` / `SR-MPLS` / `explicit-path` stanzas.
pub fn lower_ios_eos_mpls_top_node(
    tree: &Tree,
    node_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["mpls", "ip"] => {
            model
                .mpls_mut()
                .ldp
                .get_or_insert_with(LdpConfig::default)
                .enabled = true;
            consumed.mark(node_id);
            true
        }
        ["mpls", "label", "range", low_s, high_s]
        | ["mpls", "label", "range", "dynamic", low_s, high_s] => {
            if let (Ok(low), Ok(high)) = (low_s.parse::<u32>(), high_s.parse::<u32>()) {
                model
                    .mpls_mut()
                    .ldp
                    .get_or_insert_with(LdpConfig::default)
                    .label_range = Some(LabelBlock::new(low, high));
                consumed.mark(node_id);
                true
            } else {
                false
            }
        }
        ["mpls", "ldp", "explicit-null"] => {
            let ldp = model.mpls_mut().ldp.get_or_insert_with(LdpConfig::default);
            ldp.enabled = true;
            ldp.explicit_null = true;
            consumed.mark(node_id);
            true
        }
        ["mpls", "ldp"] => {
            let ldp = model.mpls_mut().ldp.get_or_insert_with(LdpConfig::default);
            ldp.enabled = true;
            let mut all_ok = true;
            for cid in tree.arena[node_id].children.iter() {
                let Some(child) = tree.get(cid) else {
                    continue;
                };
                let ctoks: Vec<&str> = child.text.split_whitespace().collect();
                match ctoks.as_slice() {
                    ["no", "shutdown"] => consumed.mark(cid),
                    ["router-id", ip_s] => {
                        if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                            ldp.router_id = Some(ip);
                            consumed.mark(cid);
                        } else {
                            all_ok = false;
                        }
                    }
                    ["explicit-null"] => {
                        ldp.explicit_null = true;
                        consumed.mark(cid);
                    }
                    _ => all_ok = false,
                }
            }
            if all_ok {
                consumed.mark(node_id);
            }
            true
        }
        ["segment-routing", "mpls"] => {
            let mut all_ok = true;
            for cid in tree.arena[node_id].children.iter() {
                let Some(child) = tree.get(cid) else {
                    continue;
                };
                let ctoks: Vec<&str> = child.text.split_whitespace().collect();
                if let ["global-block", low_s, high_s] = ctoks.as_slice()
                    && let (Ok(low), Ok(high)) = (low_s.parse::<u32>(), high_s.parse::<u32>())
                {
                    model.mpls_mut().srgb = Some(LabelBlock::new(low, high));
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            if all_ok {
                consumed.mark(node_id);
            }
            true
        }
        ["ip", "explicit-path", "name", ep_name, ..] | ["router", "explicit-path", ep_name] => {
            lower_xr_explicit_path(tree, node_id, ep_name, model, consumed);
            true
        }
        _ => false,
    }
}

/// Lowers per-interface MPLS/LDP/RSVP/TE leaf commands on Cisco IOS / IOS-XE / Arista EOS.
pub fn lower_ios_eos_mpls_interface_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["mpls", "ip"] | ["mpls", "ldp", "interface", "enable"] => {
            let m = iface.mpls_mut();
            m.mpls_enabled = true;
            m.ldp_enabled = Some(true);
            true
        }
        ["mpls", "traffic-eng", "tunnels"] | ["mpls", "te", "tunnel", "enable"] => {
            let m = iface.mpls_mut();
            m.mpls_enabled = true;
            m.te_enabled = true;
            true
        }
        ["mpls", "traffic-eng", "administrative-weight", w_s] => {
            if let Ok(w) = w_s.parse::<u32>() {
                iface.mpls_mut().te_metric = Some(w);
                true
            } else {
                false
            }
        }
        ["ip", "rsvp", "bandwidth", bw_s, ..] => {
            if let Ok(bw) = bw_s.parse::<u64>() {
                let m = iface.mpls_mut();
                m.rsvp_enabled = true;
                m.rsvp_bandwidth_kbps = Some(bw);
                true
            } else {
                false
            }
        }
        ["isis", "mpls", "ldp", "sync"] | ["mpls", "ldp", "sync"] => {
            iface.mpls_mut().ldp_igp_sync = true;
            true
        }
        [
            "isis",
            "address-family",
            "fast-reroute",
            "ti-lfa",
            "mode",
            mode @ ("link-protection" | "node-protection"),
        ] => {
            let tl = iface
                .mpls_mut()
                .ti_lfa
                .get_or_insert_with(TiLfaConfig::default);
            tl.enabled = true;
            if *mode == "node-protection" {
                tl.node_protection = true;
            }
            if let Some(isis) = iface.isis.as_mut() {
                isis.frr_per_prefix = true;
                isis.frr_ti_lfa = true;
            }
            true
        }
        _ => false,
    }
}

/// Lowers Junos `set protocols mpls|rsvp|ldp|source-packet-routing ...` statements.
pub fn lower_junos_mpls_tokens(tokens: &[&str], model: &mut NeutralConfig) -> bool {
    if let ["mpls", "label-switched-path", rest @ ..] = tokens {
        return lower_junos_mpls_lsp_tokens(rest, model);
    }
    match tokens {
        ["mpls", "interface", ifname] => {
            ensure_iface(model, ifname).mpls_mut().mpls_enabled = true;
            true
        }
        ["mpls", "interface", ifname, "te-metric", m_s] => m_s.parse::<u32>().is_ok_and(|m| {
            let mi = ensure_iface(model, ifname).mpls_mut();
            mi.mpls_enabled = true;
            mi.te_metric = Some(m);
            true
        }),
        ["mpls", "interface", ifname, "srlg", srlg] => {
            let mi = ensure_iface(model, ifname).mpls_mut();
            mi.mpls_enabled = true;
            mi.srlgs.insert((*srlg).to_string());
            true
        }
        ["rsvp", "interface", ifname] => {
            let mi = ensure_iface(model, ifname).mpls_mut();
            mi.mpls_enabled = true;
            mi.rsvp_enabled = true;
            true
        }
        ["rsvp", "interface", ifname, "bandwidth", bw_s] => bw_s.parse::<u64>().is_ok_and(|bw| {
            let mi = ensure_iface(model, ifname).mpls_mut();
            mi.mpls_enabled = true;
            mi.rsvp_enabled = true;
            mi.rsvp_bandwidth_kbps = Some(bw);
            true
        }),
        ["ldp", "interface", ifname] => {
            let ldp = model.mpls_mut().ldp.get_or_insert_with(LdpConfig::default);
            ldp.enabled = true;
            ldp.interfaces.insert((*ifname).to_string());
            let mi = ensure_iface(model, ifname).mpls_mut();
            mi.mpls_enabled = true;
            mi.ldp_enabled = Some(true);
            true
        }
        ["ldp", "transport-address", ip_s] => ip_s.parse::<Ipv4Addr>().is_ok_and(|ip| {
            let ldp = model.mpls_mut().ldp.get_or_insert_with(LdpConfig::default);
            ldp.enabled = true;
            ldp.router_id = Some(ip);
            true
        }),
        ["source-packet-routing", "srgb", "start-label", start_s] => {
            start_s.parse::<u32>().is_ok_and(|start| {
                let block = model
                    .mpls_mut()
                    .srgb
                    .get_or_insert_with(|| LabelBlock::new(start, start.saturating_add(7999)));
                block.start = start;
                if block.end < start {
                    block.end = start.saturating_add(7999);
                }
                true
            })
        }
        ["source-packet-routing", "srgb", "index-range", range_s] => {
            range_s.parse::<u32>().is_ok_and(|range| {
                let block = model
                    .mpls_mut()
                    .srgb
                    .get_or_insert_with(LabelBlock::default_srgb);
                block.end = block.start.saturating_add(range.saturating_sub(1));
                true
            })
        }
        _ => false,
    }
}

fn lower_junos_mpls_lsp_tokens(tokens: &[&str], model: &mut NeutralConfig) -> bool {
    match tokens {
        [name, "to", ip_s] => ip_s.parse::<IpAddr>().is_ok_and(|dest| {
            let mpls = model.mpls_mut();
            if let Some(t) = mpls.rsvp_tunnels.iter_mut().find(|t| t.name == *name) {
                t.destination = dest;
            } else {
                mpls.rsvp_tunnels.push(RsvpTeTunnel {
                    name: (*name).to_string(),
                    destination: dest,
                    source_interface: None,
                    bandwidth_kbps: None,
                    setup_priority: 7,
                    holding_priority: 7,
                    metric_type: TeMetricType::Te,
                    affinity_exclude_any: std::collections::BTreeSet::new(),
                    affinity_include_any: std::collections::BTreeSet::new(),
                    affinity_include_all: std::collections::BTreeSet::new(),
                    cspf: true,
                    fast_reroute: false,
                    autoroute_announce: true,
                    enabled: true,
                    path_options: Vec::new(),
                });
            }
            true
        }),
        [name, "bandwidth", bw_s] => bw_s.parse::<u64>().is_ok_and(|bw| {
            if let Some(t) = model
                .mpls_mut()
                .rsvp_tunnels
                .iter_mut()
                .find(|t| t.name == *name)
            {
                t.bandwidth_kbps = Some(bw);
            }
            true
        }),
        [name, "priority", sp_s, hp_s] => match (sp_s.parse::<u8>(), hp_s.parse::<u8>()) {
            (Ok(sp), Ok(hp)) => {
                if let Some(t) = model
                    .mpls_mut()
                    .rsvp_tunnels
                    .iter_mut()
                    .find(|t| t.name == *name)
                {
                    t.setup_priority = sp.min(7);
                    t.holding_priority = hp.min(7);
                }
                true
            }
            _ => false,
        },
        _ => false,
    }
}
