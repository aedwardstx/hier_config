//! Shared multi-vendor MPLS, `SR-MPLS`, `Flex-Algo`, `LDP`, `RSVP-TE`, `SR-TE`, and `TI-LFA`
//! lowering and lossless rendering helpers (`#10136`, `#9991`).

use std::collections::BTreeSet;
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

fn add(tree: &mut Tree, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
    Ok(tree.add_child(parent, text, false, false)?)
}

pub(crate) fn lower_block(
    tree: &Tree,
    node_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(NodeId, &str, &mut ConsumedNodes) -> bool,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !f(cid, &child.text, consumed) {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(node_id);
    }
    all_ok
}

pub(crate) fn lower_leaf_block(
    tree: &Tree,
    node_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(&[&str]) -> bool,
) -> bool {
    lower_block(tree, node_id, consumed, |cid, text, c| {
        let toks: Vec<&str> = text.split_whitespace().collect();
        if f(&toks) {
            c.mark(cid);
            true
        } else {
            false
        }
    })
}

fn lower_iface_blocks(
    tree: &Tree,
    node_id: NodeId,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
    mut f: impl FnMut(NodeId, String, &mut ConsumedNodes) -> bool,
) -> bool {
    lower_block(tree, node_id, consumed, |cid, text, c| {
        let Some(raw_if) = text.trim().strip_prefix("interface ") else {
            return false;
        };
        f(cid, canon_iface(raw_if.trim()), c)
    })
}

const fn new_rsvp_tunnel(
    name: String,
    destination: IpAddr,
    autoroute_announce: bool,
) -> RsvpTeTunnel {
    RsvpTeTunnel {
        name,
        destination,
        source_interface: None,
        bandwidth_kbps: None,
        setup_priority: 7,
        holding_priority: 7,
        metric_type: TeMetricType::Te,
        affinity_exclude_any: BTreeSet::new(),
        affinity_include_any: BTreeSet::new(),
        affinity_include_all: BTreeSet::new(),
        cspf: true,
        fast_reroute: false,
        autoroute_announce,
        enabled: true,
        path_options: Vec::new(),
    }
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
    match text {
        "segment-routing" => lower_xr_segment_routing(tree, node_id, model, consumed, canon_iface),
        "performance-measurement" => {
            lower_xr_perf_measurement(tree, node_id, model, consumed, canon_iface);
        }
        "srlg" => lower_xr_srlg(tree, node_id, model, consumed, canon_iface),
        "mpls ldp" => lower_xr_mpls_ldp(tree, node_id, model, consumed, canon_iface),
        "mpls traffic-eng" => lower_xr_mpls_te(tree, node_id, model, consumed, canon_iface),
        "rsvp" => lower_xr_rsvp(tree, node_id, model, consumed, canon_iface),
        _ => {
            if let Some(name) = text.strip_prefix("explicit-path name ") {
                lower_xr_explicit_path(tree, node_id, name.trim(), model, consumed);
                return true;
            }
            return false;
        }
    }
    true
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
    let mut tunnel = new_rsvp_tunnel(
        iface_name.to_string(),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        false,
    );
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

pub(crate) fn ensure_iface<'a>(
    model: &'a mut NeutralConfig,
    name: &str,
) -> &'a mut NeutralInterface {
    model
        .defined_structures_mut()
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
    lower_block(tree, node_id, consumed, |cid, text, c| {
        let toks: Vec<&str> = text.split_whitespace().collect();
        match toks.as_slice() {
            [kind @ ("global-block" | "local-block"), low_s, high_s] => {
                if let (Ok(start), Ok(end)) = (low_s.parse::<u32>(), high_s.parse::<u32>()) {
                    let block = Some(LabelBlock::new(start, end));
                    if *kind == "global-block" {
                        model.mpls_mut().srgb = block;
                    } else {
                        model.mpls_mut().srlb = block;
                    }
                    c.mark(cid);
                    true
                } else {
                    false
                }
            }
            ["adjacency-sid"] => lower_xr_sr_adj_sid_block(tree, cid, model, c, canon_iface),
            ["srv6"] => crate::srv6_codecs::lower_xr_srv6_block(tree, cid, model, c),
            ["traffic-eng"] => lower_xr_sr_te_block(tree, cid, model, c),
            _ => false,
        }
    });
}

fn lower_xr_sr_adj_sid_block(
    tree: &Tree,
    block_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) -> bool {
    lower_iface_blocks(tree, block_id, consumed, canon_iface, |cid, ifname, c| {
        lower_block(tree, cid, c, |af_id, af_text, c| {
            let af_line = af_text.trim();
            if af_line != "address-family ipv4 unicast" && af_line != "address-family ipv6 unicast"
            {
                return false;
            }
            let is_v6 = af_line.contains("ipv6");
            lower_leaf_block(tree, af_id, c, |stoks| {
                parse_xr_adj_sid_tokens(stoks, is_v6).is_some_and(|adj_sid| {
                    ensure_iface(model, &ifname)
                        .mpls_mut()
                        .adj_sids
                        .push(adj_sid);
                    true
                })
            })
        })
    })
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
    lower_block(tree, te_id, consumed, |cid, text, c| {
        let toks: Vec<&str> = text.split_whitespace().collect();
        match toks.as_slice() {
            ["maximum-sid-depth", n_s] => n_s.parse::<u8>().is_ok_and(|n| {
                model.mpls_mut().maximum_sid_depth = Some(n);
                c.mark(cid);
                true
            }),
            ["segment-list", "name", sl_name] | ["segment-list", sl_name] => {
                lower_xr_sr_segment_list(tree, cid, sl_name, model, c)
            }
            ["srv6-segment-list", name] => {
                crate::srv6_codecs::lower_xr_srv6_segment_list(tree, cid, name, model, c)
            }
            ["srv6-policy", name] => {
                crate::srv6_codecs::lower_xr_srv6_te_policy(tree, cid, name, model, c)
            }
            ["policy", pol_name] => lower_xr_sr_policy(tree, cid, pol_name, model, c),
            ["on-demand", "color", color_s] => color_s
                .parse::<u32>()
                .is_ok_and(|color| lower_xr_sr_odn(tree, cid, color, model, c)),
            _ => false,
        }
    })
}

fn lower_xr_sr_segment_list(
    tree: &Tree,
    sl_id: NodeId,
    sl_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut segs = Vec::new();
    let all_ok = lower_leaf_block(tree, sl_id, consumed, |toks| {
        let parsed = match toks {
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
        parsed.is_some_and(|seg| {
            segs.push(seg);
            true
        })
    });
    model
        .mpls_mut()
        .sr_segment_lists
        .insert(sl_name.to_string(), segs);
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
        let ok = match toks.as_slice() {
            ["color", c_s, "end-point", "ipv4" | "ipv6", ep_s] => {
                if let (Ok(c), Ok(ep)) = (c_s.parse::<u32>(), ep_s.parse::<IpAddr>()) {
                    color = c;
                    endpoint = Some(ep);
                    consumed.mark(cid);
                    true
                } else {
                    false
                }
            }
            ["binding-sid", "mpls", lbl_s] => lbl_s.parse::<u32>().is_ok_and(|lbl| {
                binding_sid = Some(lbl);
                consumed.mark(cid);
                true
            }),
            ["autoroute", "announce"] => {
                autoroute_announce = true;
                consumed.mark(cid);
                true
            }
            ["candidate-paths"] => {
                lower_xr_sr_candidate_paths(tree, cid, &mut candidate_paths, consumed)
            }
            _ => false,
        };
        all_ok &= ok;
    }

    let Some(ep) = endpoint else {
        return false;
    };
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
}

fn lower_xr_sr_candidate_paths(
    tree: &Tree,
    cp_id: NodeId,
    out: &mut Vec<SrCandidatePath>,
    consumed: &mut ConsumedNodes,
) -> bool {
    lower_block(tree, cp_id, consumed, |cid, text, c| {
        let toks: Vec<&str> = text.split_whitespace().collect();
        let ["preference", pref_s] = toks.as_slice() else {
            return false;
        };
        pref_s
            .parse::<u32>()
            .is_ok_and(|pref| lower_xr_sr_preference_block(tree, cid, pref, out, c))
    })
}

fn lower_xr_sr_preference_block(
    tree: &Tree,
    cid: NodeId,
    preference: u32,
    out: &mut Vec<SrCandidatePath>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut dynamic_metric = TeMetricType::Igp;
    let mut max_metric = None;
    let mut exclude_any = BTreeSet::new();
    let mut include_any = BTreeSet::new();
    let mut include_all = BTreeSet::new();
    let mut is_dynamic = false;

    let pref_ok = lower_block(tree, cid, consumed, |scid, text, c| {
        let stoks: Vec<&str> = text.split_whitespace().collect();
        match stoks.as_slice() {
            ["explicit", "segment-list", sl_name] => {
                out.push(SrCandidatePath {
                    preference,
                    kind: SrCandidatePathKind::Explicit {
                        segment_list: (*sl_name).to_string(),
                        weight: 1,
                    },
                });
                c.mark(scid);
                true
            }
            ["explicit", "segment-list", sl_name, "weight", w_s] => {
                w_s.parse::<u32>().is_ok_and(|weight| {
                    out.push(SrCandidatePath {
                        preference,
                        kind: SrCandidatePathKind::Explicit {
                            segment_list: (*sl_name).to_string(),
                            weight,
                        },
                    });
                    c.mark(scid);
                    true
                })
            }
            ["dynamic"] => {
                is_dynamic = true;
                lower_xr_sr_dynamic_block(tree, scid, &mut dynamic_metric, &mut max_metric, c)
            }
            ["constraints"] => lower_xr_sr_constraints_block(
                tree,
                scid,
                &mut exclude_any,
                &mut include_any,
                &mut include_all,
                c,
            ),
            _ => false,
        }
    });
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
    pref_ok
}

fn lower_xr_sr_dynamic_block(
    tree: &Tree,
    dyn_id: NodeId,
    metric_type: &mut TeMetricType,
    max_metric: &mut Option<u64>,
    consumed: &mut ConsumedNodes,
) -> bool {
    lower_leaf_block(tree, dyn_id, consumed, |toks| match toks {
        ["metric", "type", mt] | ["metric", mt] => TeMetricType::parse_token(mt).is_some_and(|p| {
            *metric_type = p;
            true
        }),
        ["metric", "margin", ..] => true,
        ["bounds", "cumulative", "type", _, v_s] => v_s.parse::<u64>().is_ok_and(|v| {
            *max_metric = Some(v);
            true
        }),
        _ => false,
    })
}

fn lower_xr_sr_constraints_block(
    tree: &Tree,
    c_id: NodeId,
    exclude_any: &mut BTreeSet<String>,
    include_any: &mut BTreeSet<String>,
    include_all: &mut BTreeSet<String>,
    consumed: &mut ConsumedNodes,
) -> bool {
    lower_block(tree, c_id, consumed, |cid, text, c| {
        if text.trim() != "affinity" {
            return false;
        }
        lower_block(tree, cid, c, |aid, atext, c| {
            let atoks: Vec<&str> = atext.split_whitespace().collect();
            let Some((&kind, rest)) = atoks.split_first() else {
                return false;
            };
            let target = match kind {
                "exclude-any" => &mut *exclude_any,
                "include-any" => &mut *include_any,
                "include-all" => &mut *include_all,
                _ => return false,
            };
            match rest {
                [] => lower_leaf_block(tree, aid, c, |toks| match toks {
                    ["name", names @ ..] if !names.is_empty() => {
                        target.extend(names.iter().map(|&n| n.to_string()));
                        true
                    }
                    [single] => {
                        target.insert((*single).to_string());
                        true
                    }
                    _ => false,
                }),
                ["name", names @ ..] | names if !names.is_empty() => {
                    target.extend(names.iter().map(|&n| n.to_string()));
                    c.mark(aid);
                    true
                }
                _ => false,
            }
        })
    })
}

fn lower_xr_rsvp(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) {
    lower_iface_blocks(tree, node_id, consumed, canon_iface, |cid, ifname, c| {
        let mi = ensure_iface(model, &ifname).mpls_mut();
        mi.mpls_enabled = true;
        mi.rsvp_enabled = true;
        lower_leaf_block(tree, cid, c, |toks| match toks {
            ["bandwidth", bw_s, ..] => bw_s.parse::<u64>().is_ok_and(|bw| {
                mi.rsvp_bandwidth_kbps = Some(bw);
                true
            }),
            _ => false,
        })
    });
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
        affinity_exclude_any: BTreeSet::new(),
        affinity_include_any: BTreeSet::new(),
        affinity_include_all: BTreeSet::new(),
        maximum_sid_depth: None,
    };
    let all_ok = lower_block(tree, odn_id, consumed, |cid, text, c| {
        let toks: Vec<&str> = text.split_whitespace().collect();
        match toks.as_slice() {
            ["dynamic"] => {
                lower_xr_sr_dynamic_block(tree, cid, &mut tmpl.metric_type, &mut tmpl.max_metric, c)
            }
            ["constraints"] => lower_xr_sr_constraints_block(
                tree,
                cid,
                &mut tmpl.affinity_exclude_any,
                &mut tmpl.affinity_include_any,
                &mut tmpl.affinity_include_all,
                c,
            ),
            ["maximum-sid-depth", n_s] => n_s.parse::<u8>().is_ok_and(|n| {
                tmpl.maximum_sid_depth = Some(n);
                c.mark(cid);
                true
            }),
            _ => false,
        }
    });
    model.mpls_mut().sr_odn_colors.insert(color, tmpl);
    all_ok
}

fn lower_xr_perf_measurement(
    tree: &Tree,
    pm_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) {
    lower_iface_blocks(tree, pm_id, consumed, canon_iface, |cid, ifname, c| {
        lower_block(tree, cid, c, |dm_id, dm_text, c| {
            if dm_text.trim() != "delay-measurement" {
                return false;
            }
            lower_leaf_block(tree, dm_id, c, |ltoks| match ltoks {
                ["advertise-delay", us_s] => us_s.parse::<u32>().is_ok_and(|us| {
                    ensure_iface(model, &ifname).mpls_mut().delay_us = Some(us);
                    true
                }),
                _ => false,
            })
        })
    });
}

fn lower_xr_srlg(
    tree: &Tree,
    srlg_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) {
    lower_iface_blocks(tree, srlg_id, consumed, canon_iface, |cid, ifname, c| {
        lower_leaf_block(tree, cid, c, |ltoks| match ltoks {
            ["name" | "value", val] => {
                ensure_iface(model, &ifname)
                    .mpls_mut()
                    .srlgs
                    .insert((*val).to_string());
                true
            }
            _ => false,
        })
    });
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
    lower_leaf_block(tree, ldp_id, consumed, |toks| match toks {
        ["router-id", ip_s] => ip_s.parse::<Ipv4Addr>().is_ok_and(|ip| {
            ldp.router_id = Some(ip);
            true
        }),
        ["explicit-null"] => {
            ldp.explicit_null = true;
            true
        }
        ["igp", "sync", "delay", secs_s] => secs_s.parse::<u32>().is_ok_and(|secs| {
            ldp.igp_sync_delay_secs = Some(secs);
            true
        }),
        ["interface", raw_if] => {
            let ifname = canon_iface(raw_if);
            ldp.interfaces.insert(ifname.clone());
            ldp_ifaces.push(ifname);
            true
        }
        ["neighbor", ip_s, "targeted"] => ip_s.parse::<IpAddr>().is_ok_and(|ip| {
            ldp.targeted_peers.insert(ip);
            true
        }),
        _ => false,
    });
    for ifname in ldp_ifaces {
        let m = ensure_iface(model, &ifname).mpls_mut();
        m.mpls_enabled = true;
        m.ldp_enabled = Some(true);
    }
}

fn lower_xr_mpls_te(
    tree: &Tree,
    te_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canon_iface: fn(&str) -> String,
) {
    lower_iface_blocks(tree, te_id, consumed, canon_iface, |cid, ifname, c| {
        let m = ensure_iface(model, &ifname).mpls_mut();
        m.te_enabled = true;
        m.mpls_enabled = true;
        lower_leaf_block(tree, cid, c, |ltoks| match ltoks {
            ["admin-weight", w_s] => w_s.parse::<u32>().is_ok_and(|w| {
                m.te_metric = Some(w);
                true
            }),
            ["attribute-names", names @ ..] if !names.is_empty() => {
                m.affinities.extend(names.iter().map(|&n| n.to_string()));
                true
            }
            _ => false,
        })
    });
}

fn lower_xr_explicit_path(
    tree: &Tree,
    ep_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut hops = Vec::new();
    lower_leaf_block(tree, ep_id, consumed, |toks| {
        let parsed = match toks {
            ["index", idx_s, "next-address", rest @ ..] => {
                let (strict, ip_s) = match rest {
                    ["strict", "ipv4", "unicast", ip]
                    | ["strict", ip]
                    | ["ipv4", "unicast", ip]
                    | [ip] => (true, *ip),
                    ["loose", "ipv4", "unicast", ip] | ["loose", ip] => (false, *ip),
                    _ => return false,
                };
                idx_s
                    .parse::<u32>()
                    .ok()
                    .zip(ip_s.parse::<IpAddr>().ok())
                    .map(|(index, target)| ExplicitPathHop {
                        index,
                        target,
                        strict,
                    })
            }
            _ => None,
        };
        parsed.is_some_and(|hop| {
            hops.push(hop);
            true
        })
    });
    hops.sort_by_key(|h| h.index);
    model.mpls_mut().explicit_paths.insert(
        name.to_string(),
        ExplicitPath {
            name: name.to_string(),
            hops,
        },
    );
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
    let Some(mpls) = model.mpls() else {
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
        .filter_map(|(n, i)| i.mpls().and_then(|m| m.delay_us).map(|d| (n.as_str(), d)))
        .collect();
    if !pm_ifaces.is_empty() {
        let pm_id = add(tree, tree.root, "performance-measurement")?;
        for (ifname, delay_us) in pm_ifaces {
            let if_id = add(tree, pm_id, &format!("interface {ifname}"))?;
            let dm_id = add(tree, if_id, "delay-measurement")?;
            add(tree, dm_id, &format!("advertise-delay {delay_us}"))?;
        }
    }

    let srlg_ifaces: Vec<(&str, &BTreeSet<String>)> = model
        .interfaces
        .iter()
        .filter_map(|(n, i)| {
            i.mpls()
                .filter(|m| !m.srlgs.is_empty())
                .map(|m| (n.as_str(), &m.srlgs))
        })
        .collect();
    if !srlg_ifaces.is_empty() {
        let srlg_id = add(tree, tree.root, "srlg")?;
        for (ifname, srlgs) in srlg_ifaces {
            let if_id = add(tree, srlg_id, &format!("interface {ifname}"))?;
            for srlg in srlgs {
                let kw = if srlg.chars().all(|c| c.is_ascii_digit()) {
                    "value"
                } else {
                    "name"
                };
                add(tree, if_id, &format!("{kw} {srlg}"))?;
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
        .any(|i| i.mpls().is_some_and(|m| !m.adj_sids.is_empty()));
    let has_te = mpls.maximum_sid_depth.is_some()
        || !mpls.sr_segment_lists.is_empty()
        || !mpls.sr_policies.is_empty()
        || !mpls.sr_odn_colors.is_empty();
    if mpls.srgb.is_none() && mpls.srlb.is_none() && !has_adj && !has_te {
        return Ok(());
    }
    let sr_id = add(tree, tree.root, "segment-routing")?;
    if let Some(srgb) = mpls.srgb {
        add(
            tree,
            sr_id,
            &format!("global-block {} {}", srgb.start, srgb.end),
        )?;
    }
    if let Some(srlb) = mpls.srlb {
        add(
            tree,
            sr_id,
            &format!("local-block {} {}", srlb.start, srlb.end),
        )?;
    }
    if has_adj {
        let adj_id = add(tree, sr_id, "adjacency-sid")?;
        for (ifname, iface) in &model.interfaces {
            let Some(m) = iface.mpls().filter(|m| !m.adj_sids.is_empty()) else {
                continue;
            };
            let if_id = add(tree, adj_id, &format!("interface {ifname}"))?;
            let af_id = add(tree, if_id, "address-family ipv4 unicast")?;
            for sid in &m.adj_sids {
                let kind = if sid.is_absolute { "absolute" } else { "index" };
                let suffix = if sid.protected { "" } else { " unprotected" };
                add(
                    tree,
                    af_id,
                    &format!("adjacency-sid {kind} {}{suffix}", sid.value),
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
    let te_id = add(tree, sr_id, "traffic-eng")?;
    if let Some(msd) = mpls.maximum_sid_depth {
        add(tree, te_id, &format!("maximum-sid-depth {msd}"))?;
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
        let list_node = add(tree, te_id, &format!("segment-list name {sl_name}"))?;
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
            add(tree, list_node, &line)?;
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
        let pol_node = add(tree, te_id, &format!("policy {}", pol.name))?;
        let fam = if pol.endpoint.is_ipv6() {
            "ipv6"
        } else {
            "ipv4"
        };
        add(
            tree,
            pol_node,
            &format!("color {} end-point {fam} {}", pol.color, pol.endpoint),
        )?;
        if let Some(bsid) = pol.binding_sid {
            add(tree, pol_node, &format!("binding-sid mpls {bsid}"))?;
        }
        if pol.autoroute_announce {
            add(tree, pol_node, "autoroute announce")?;
        }
        if !pol.candidate_paths.is_empty() {
            let cp_node = add(tree, pol_node, "candidate-paths")?;
            for cp in &pol.candidate_paths {
                let pref_node = add(tree, cp_node, &format!("preference {}", cp.preference))?;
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
                        add(tree, pref_node, &line)?;
                    }
                    SrCandidatePathKind::Dynamic {
                        metric_type,
                        affinity_exclude_any,
                        affinity_include_any,
                        affinity_include_all,
                        ..
                    } => {
                        let dyn_node = add(tree, pref_node, "dynamic")?;
                        add(
                            tree,
                            dyn_node,
                            &format!("metric type {}", metric_type.as_str()),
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
        let odn_node = add(tree, te_id, &format!("on-demand color {}", tmpl.color))?;
        let dyn_node = add(tree, odn_node, "dynamic")?;
        add(
            tree,
            dyn_node,
            &format!("metric type {}", tmpl.metric_type.as_str()),
        )?;
        emit_xr_sr_constraints(
            tree,
            odn_node,
            &tmpl.affinity_exclude_any,
            &tmpl.affinity_include_any,
            &tmpl.affinity_include_all,
        )?;
        if let Some(msd) = tmpl.maximum_sid_depth {
            add(tree, odn_node, &format!("maximum-sid-depth {msd}"))?;
        }
    }
    Ok(())
}

fn emit_xr_sr_constraints(
    tree: &mut Tree,
    parent_id: NodeId,
    exclude_any: &BTreeSet<String>,
    include_any: &BTreeSet<String>,
    include_all: &BTreeSet<String>,
) -> Result<(), RenderError> {
    if exclude_any.is_empty() && include_any.is_empty() && include_all.is_empty() {
        return Ok(());
    }
    let c_id = add(tree, parent_id, "constraints")?;
    let a_id = add(tree, c_id, "affinity")?;
    for (kw, set) in [
        ("exclude-any", exclude_any),
        ("include-any", include_any),
        ("include-all", include_all),
    ] {
        for n in set {
            add(tree, a_id, &format!("{kw} name {n}"))?;
        }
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
        let ldp_id = add(tree, tree.root, "mpls ldp")?;
        if let Some(rid) = ldp.router_id {
            add(tree, ldp_id, &format!("router-id {rid}"))?;
        }
        if ldp.explicit_null {
            add(tree, ldp_id, "explicit-null")?;
        }
        if let Some(delay) = ldp.igp_sync_delay_secs {
            add(tree, ldp_id, &format!("igp sync delay {delay}"))?;
        }
        for ifname in &ldp.interfaces {
            add(tree, ldp_id, &format!("interface {ifname}"))?;
        }
        for peer in &ldp.targeted_peers {
            add(tree, ldp_id, &format!("neighbor {peer} targeted"))?;
        }
    }

    let te_ifaces: Vec<(&str, &hier_config_ir::MplsInterfaceConfig)> = model
        .interfaces
        .iter()
        .filter_map(|(name, iface)| {
            iface
                .mpls()
                .filter(|m| m.te_enabled || m.te_metric.is_some() || !m.affinities.is_empty())
                .map(|m| (name.as_str(), m))
        })
        .collect();
    if !te_ifaces.is_empty() {
        let te_id = add(tree, tree.root, "mpls traffic-eng")?;
        for (ifname, m) in te_ifaces {
            let if_id = add(tree, te_id, &format!("interface {ifname}"))?;
            if let Some(w) = m.te_metric {
                add(tree, if_id, &format!("admin-weight {w}"))?;
            }
            if !m.affinities.is_empty() {
                let joined: Vec<&str> = m.affinities.iter().map(String::as_str).collect();
                add(
                    tree,
                    if_id,
                    &format!("attribute-names {}", joined.join(" ")),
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
        let ep_id = add(tree, tree.root, &format!("explicit-path name {}", ep.name))?;
        for hop in &ep.hops {
            let mode = if hop.strict { "strict" } else { "loose" };
            add(
                tree,
                ep_id,
                &format!("index {} next-address {mode} {}", hop.index, hop.target),
            )?;
        }
    }
    for tun in &mpls.rsvp_tunnels {
        let tid = add(tree, tree.root, &format!("interface {}", tun.name))?;
        if let Some(src) = &tun.source_interface {
            add(tree, tid, &format!("ipv4 unnumbered {src}"))?;
        }
        add(tree, tid, &format!("destination {}", tun.destination))?;
        if let Some(bw) = tun.bandwidth_kbps {
            add(tree, tid, &format!("signalled-bandwidth {bw}"))?;
        }
        if tun.setup_priority != 7 || tun.holding_priority != 7 {
            add(
                tree,
                tid,
                &format!("priority {} {}", tun.setup_priority, tun.holding_priority),
            )?;
        }
        if tun.autoroute_announce {
            add(tree, tid, "autoroute announce")?;
        }
        if tun.fast_reroute {
            add(tree, tid, "fast-reroute")?;
        }
        if !tun.enabled {
            add(tree, tid, "shutdown")?;
        }
        for po in &tun.path_options {
            let line = match &po.explicit_path {
                Some(ep) => format!("path-option {} explicit name {ep}", po.priority),
                None => format!("path-option {} dynamic", po.priority),
            };
            add(tree, tid, &line)?;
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
            lower_leaf_block(tree, node_id, consumed, |ctoks| match ctoks {
                ["no", "shutdown"] => true,
                ["router-id", ip_s] => ip_s.parse::<Ipv4Addr>().is_ok_and(|ip| {
                    ldp.router_id = Some(ip);
                    true
                }),
                ["explicit-null"] => {
                    ldp.explicit_null = true;
                    true
                }
                _ => false,
            });
            true
        }
        ["segment-routing", "mpls"] => {
            lower_leaf_block(tree, node_id, consumed, |ctoks| match ctoks {
                ["global-block", low_s, high_s] => {
                    if let (Ok(low), Ok(high)) = (low_s.parse::<u32>(), high_s.parse::<u32>()) {
                        model.mpls_mut().srgb = Some(LabelBlock::new(low, high));
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            });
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
            if let Some(isis) = iface.protocols.as_deref_mut().and_then(|p| p.isis.as_mut()) {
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
                mpls.rsvp_tunnels
                    .push(new_rsvp_tunnel((*name).to_string(), dest, true));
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
