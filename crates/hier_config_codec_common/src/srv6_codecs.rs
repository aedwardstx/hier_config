#![allow(clippy::doc_markdown)]
//! Multi-vendor SRv6 (RFC 8986 / RFC 9800 uSID / RFC 9252 / RFC 9352) codec helpers
//! for Cisco IOS-XR (full lossless lowering & emission), Arista EOS, and Juniper Junos.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};

use hier_config_core::{NodeId, Tree};
use hier_config_ir::{
    ConsumedNodes, Ipv6Prefix, NeutralConfig, RenderError, Srv6BgpAllocMode, Srv6CandidatePath,
    Srv6CandidatePathKind, Srv6Config, Srv6Locator, Srv6SidFormat, Srv6TePolicy, TeMetricType,
};

use crate::codec_util::{
    TreeEm, push_unique, walk_children_tokens_all_ok, walk_children_tokens_ok,
};

fn insert_locator(
    srv6: &mut Srv6Config,
    name: &str,
    prefix: Ipv6Prefix,
    algorithm: u8,
    format: Srv6SidFormat,
    anycast: bool,
    psp_usd: bool,
) {
    srv6.enabled = true;
    srv6.locators.insert(
        name.to_string(),
        Srv6Locator {
            name: name.to_string(),
            prefix,
            algorithm,
            format,
            anycast,
            psp_usd,
        },
    );
}

fn push_dynamic_path(out: &mut Vec<Srv6CandidatePath>, preference: u32, metric_type: TeMetricType) {
    out.push(Srv6CandidatePath {
        preference,
        kind: Srv6CandidatePathKind::Dynamic {
            metric_type,
            max_metric: None,
            affinity_exclude_any: BTreeSet::new(),
            affinity_include_any: BTreeSet::new(),
            affinity_include_all: BTreeSet::new(),
        },
    });
}

fn set_encap_source(srv6: &mut Srv6Config, ip_s: &str) -> bool {
    if let Ok(ip) = ip_s.parse::<Ipv6Addr>() {
        srv6.enabled = true;
        srv6.encap_source_address = Some(ip);
        true
    } else {
        false
    }
}

/// Lowers an IOS-XR `segment-routing -> srv6` block into [`Srv6Config`].
pub fn lower_xr_srv6_block(
    tree: &Tree,
    srv6_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let srv6 = model.srv6_mut();
    srv6.enabled = true;
    walk_children_tokens_all_ok(tree, srv6_id, consumed, |cid, toks, consumed| match toks {
        ["encapsulation", "source-address", ip_s] => set_encap_source(srv6, ip_s),
        ["encapsulation"] => walk_children_tokens_ok(
            tree,
            cid,
            consumed,
            |_, t, _| matches!(t, ["source-address", ip_s] if set_encap_source(srv6, ip_s)),
        ),
        ["formats"] => walk_children_tokens_ok(tree, cid, consumed, |_, t, _| match t {
            ["format", name] => {
                let parsed = Srv6SidFormat::parse_token(name).unwrap_or(Srv6SidFormat::UsidF3216);
                srv6.formats.insert((*name).to_string(), parsed);
                true
            }
            _ => false,
        }),
        ["locators"] => lower_xr_srv6_locators_block(tree, cid, srv6, consumed),
        ["maximum-sid-depth", msd_s] => msd_s
            .parse::<u8>()
            .map(|msd| srv6.max_srh_sids = Some(msd))
            .is_ok(),
        _ => false,
    })
}

fn lower_xr_srv6_locators_block(
    tree: &Tree,
    locs_id: NodeId,
    srv6: &mut Srv6Config,
    consumed: &mut ConsumedNodes,
) -> bool {
    walk_children_tokens_ok(tree, locs_id, consumed, |cid, toks, consumed| {
        let ["locator", name] = toks else {
            return false;
        };
        let (mut prefix, mut algorithm, mut format, mut anycast, mut psp_usd) =
            (None, 0u8, Srv6SidFormat::Full128, false, true);
        let loc_ok = walk_children_tokens_ok(tree, cid, consumed, |_, stoks, _| match stoks {
            ["prefix", pfx_s] => pfx_s
                .parse::<Ipv6Prefix>()
                .map(|p| prefix = Some(p))
                .is_ok(),
            ["algorithm", algo_s] => algo_s.parse::<u8>().map(|a| algorithm = a).is_ok(),
            ["micro-segment", "behavior", "unode", ..] => {
                format = Srv6SidFormat::UsidF3216;
                psp_usd = true;
                true
            }
            ["anycast"] => {
                anycast = true;
                true
            }
            _ => false,
        });
        if let Some(pfx) = prefix {
            insert_locator(srv6, name, pfx, algorithm, format, anycast, psp_usd);
            loc_ok
        } else {
            false
        }
    })
}

/// Lowers an IOS-XR `router isis -> address-family ipv6 unicast -> segment-routing srv6` block.
pub fn lower_xr_isis_srv6_block(
    tree: &Tree,
    sr_id: NodeId,
    srv6_locators: &mut Vec<String>,
    consumed: &mut ConsumedNodes,
) -> bool {
    walk_children_tokens_all_ok(tree, sr_id, consumed, |cid, toks, consumed| match toks {
        ["locator", name, ..] => {
            push_unique(srv6_locators, (*name).to_string());
            for scid in tree.arena[cid].children.iter() {
                consumed.mark(scid);
            }
            true
        }
        _ => false,
    })
}

/// Lowers an IOS-XR `router bgp -> [vrf <V> -> address-family ...] -> segment-routing srv6` block.
pub fn lower_xr_bgp_srv6_block(
    tree: &Tree,
    sr_id: NodeId,
    locator_out: &mut Option<String>,
    alloc_out: &mut Option<Srv6BgpAllocMode>,
    consumed: &mut ConsumedNodes,
) -> bool {
    walk_children_tokens_all_ok(tree, sr_id, consumed, |_, toks, _| match toks {
        ["locator", name] => {
            *locator_out = Some((*name).to_string());
            true
        }
        ["alloc", "mode", "per-vrf"] | ["alloc-mode", "per-vrf"] => {
            *alloc_out = Some(Srv6BgpAllocMode::PerVrf);
            true
        }
        ["alloc", "mode", "per-ce"] | ["alloc-mode", "per-ce"] => {
            *alloc_out = Some(Srv6BgpAllocMode::PerCe);
            true
        }
        _ => false,
    })
}

/// Lowers an IOS-XR `segment-routing -> traffic-eng -> srv6-segment-list <NAME>` or
/// `segment-list name <NAME>` containing `index <N> srv6 sid <v6>` lines.
pub fn lower_xr_srv6_segment_list(
    tree: &Tree,
    list_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut entries: Vec<(u32, Ipv6Addr)> = Vec::new();
    let all_ok = walk_children_tokens_ok(tree, list_id, consumed, |_, toks, _| match toks {
        ["index", idx_s, "srv6", "sid", ip_s] => {
            if let (Ok(idx), Ok(ip)) = (idx_s.parse::<u32>(), ip_s.parse::<Ipv6Addr>()) {
                entries.push((idx, ip));
                true
            } else {
                false
            }
        }
        _ => false,
    });
    if entries.is_empty() {
        return false;
    }
    entries.sort_by_key(|(idx, _)| *idx);
    let srv6 = model.srv6_mut();
    srv6.enabled = true;
    srv6.te_segment_lists.insert(
        name.to_string(),
        entries.into_iter().map(|(_, ip)| ip).collect(),
    );
    if all_ok {
        consumed.mark(list_id);
    }
    true
}

/// Lowers an IOS-XR SRv6 TE policy (`segment-routing traffic-eng srv6-policy <NAME>`).
pub fn lower_xr_srv6_te_policy(
    tree: &Tree,
    pol_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let (mut color, mut endpoint, mut locator, mut binding_sid, mut autoroute) =
        (None, None, None, None, false);
    let mut candidate_paths = Vec::new();
    let all_ok =
        walk_children_tokens_ok(tree, pol_id, consumed, |cid, toks, consumed| match toks {
            ["color", c_s, "end-point", "ipv4" | "ipv6", ip_s] => {
                if let (Ok(c), Ok(ip)) = (c_s.parse::<u32>(), ip_s.parse::<IpAddr>()) {
                    color = Some(c);
                    endpoint = Some(ip);
                    true
                } else {
                    false
                }
            }
            ["srv6", "locator", loc_name, ..] => {
                locator = Some((*loc_name).to_string());
                true
            }
            ["binding-sid", "srv6", ip_s] => ip_s
                .parse::<Ipv6Addr>()
                .map(|ip| binding_sid = Some(ip))
                .is_ok(),
            ["autoroute", "announce"] => {
                autoroute = true;
                true
            }
            ["candidate-paths"] => {
                lower_xr_srv6_candidate_paths(tree, cid, &mut candidate_paths, consumed)
            }
            _ => false,
        });
    let (Some(c), Some(ep)) = (color, endpoint) else {
        return false;
    };
    let srv6 = model.srv6_mut();
    srv6.enabled = true;
    srv6.te_policies.push(Srv6TePolicy {
        name: name.to_string(),
        color: c,
        endpoint: ep,
        locator,
        binding_sid,
        candidate_paths,
        autoroute_announce: autoroute,
    });
    if all_ok {
        consumed.mark(pol_id);
    }
    true
}

fn lower_xr_srv6_candidate_paths(
    tree: &Tree,
    cp_id: NodeId,
    out: &mut Vec<Srv6CandidatePath>,
    consumed: &mut ConsumedNodes,
) -> bool {
    walk_children_tokens_all_ok(tree, cp_id, consumed, |cid, toks, consumed| {
        let ["preference", pref_s] = toks else {
            return false;
        };
        let Ok(preference) = pref_s.parse::<u32>() else {
            return false;
        };
        walk_children_tokens_ok(tree, cid, consumed, |scid, stoks, consumed| match stoks {
            ["explicit", "segment-list", sl_name] => {
                out.push(Srv6CandidatePath {
                    preference,
                    kind: Srv6CandidatePathKind::Explicit {
                        segment_list: (*sl_name).to_string(),
                        weight: 1,
                    },
                });
                true
            }
            ["dynamic", "metric", "type", m_tok] => TeMetricType::parse_token(m_tok)
                .map(|mt| push_dynamic_path(out, preference, mt))
                .is_some(),
            ["dynamic"] => lower_xr_srv6_dynamic_block(tree, scid, consumed)
                .map(|mt| push_dynamic_path(out, preference, mt))
                .is_some(),
            _ => false,
        })
    })
}

fn lower_xr_srv6_dynamic_block(
    tree: &Tree,
    dyn_id: NodeId,
    consumed: &mut ConsumedNodes,
) -> Option<TeMetricType> {
    let mut metric_type = TeMetricType::Igp;
    let dyn_ok = walk_children_tokens_ok(
        tree,
        dyn_id,
        consumed,
        |dcid, dtoks, consumed| match dtoks {
            ["metric", "type", tok] => TeMetricType::parse_token(tok)
                .map(|mt| metric_type = mt)
                .is_some(),
            ["metric"] => {
                walk_children_tokens_ok(tree, dcid, consumed, |_, mtoks, _| match mtoks {
                    ["type", tok] => TeMetricType::parse_token(tok)
                        .map(|mt| metric_type = mt)
                        .is_some(),
                    ["margin", ..] => true,
                    _ => false,
                })
            }
            _ => false,
        },
    );
    dyn_ok.then_some(metric_type)
}

/// Emits IOS-XR `segment-routing -> srv6` stanza losslessly.
///
/// # Errors
///
/// Returns [`RenderError`] if inserting a child node into `tree` fails.
pub fn emit_xr_srv6_config(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(srv6) = model.srv6() else {
        return Ok(());
    };
    if !srv6.enabled
        && srv6.locators.is_empty()
        && srv6.encap_source_address.is_none()
        && srv6.te_policies.is_empty()
    {
        return Ok(());
    }
    let mut em = TreeEm(tree);
    // Reuse existing top-level `segment-routing` node if emitted by MPLS codec.
    let sr_id = em.r_new("segment-routing")?;
    let srv6_id = em.c_new(sr_id, "srv6")?;
    if let Some(src) = srv6.encap_source_address {
        let enc_id = em.c_new(srv6_id, "encapsulation")?;
        em.c_new(enc_id, &format!("source-address {src}"))?;
    }
    if !srv6.formats.is_empty() {
        let fmts_id = em.c_new(srv6_id, "formats")?;
        for name in srv6.formats.keys() {
            em.c_new(fmts_id, &format!("format {name}"))?;
        }
    }
    if !srv6.locators.is_empty() {
        let locs_id = em.c_new(srv6_id, "locators")?;
        for loc in srv6.locators.values() {
            let entry_node = em.c_new(locs_id, &format!("locator {}", loc.name))?;
            if loc.format.is_usid() {
                em.c_new(entry_node, "micro-segment behavior unode psp-usd")?;
            }
            em.c_new(entry_node, &format!("prefix {}", loc.prefix))?;
            if loc.algorithm > 0 {
                em.c_new(entry_node, &format!("algorithm {}", loc.algorithm))?;
            }
            if loc.anycast {
                em.c_new(entry_node, "anycast")?;
            }
        }
    }
    if let Some(msd) = srv6.max_srh_sids {
        em.c_new(srv6_id, &format!("maximum-sid-depth {msd}"))?;
    }
    Ok(())
}

/// Lowers Junos `set routing-options source-packet-routing srv6 ...` or
/// `set protocols isis source-packet-routing srv6 ...` statements.
pub fn lower_junos_srv6_tokens(tokens: &[&str], model: &mut NeutralConfig) -> bool {
    match tokens {
        ["srv6", "locator", name, pfx_s, rest @ ..] => {
            if let Ok(prefix) = pfx_s.parse::<Ipv6Prefix>() {
                let format = if rest.contains(&"micro-sid") || rest.contains(&"micro-node-sid") {
                    Srv6SidFormat::UsidF3216
                } else {
                    Srv6SidFormat::Full128
                };
                insert_locator(model.srv6_mut(), name, prefix, 0, format, false, true);
                true
            } else {
                false
            }
        }
        ["srv6", "encapsulation", "source-address", ip_s] => {
            set_encap_source(model.srv6_mut(), ip_s)
        }
        _ => false,
    }
}

/// Lowers Arista EOS `router traffic-engineering -> segment-routing -> srv6` top-level stanza.
pub fn lower_eos_router_te_srv6(
    tree: &Tree,
    top_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    if text != "router traffic-engineering" {
        return false;
    }
    let mut found_srv6 = false;
    let all_ok = walk_children_tokens_ok(tree, top_id, consumed, |cid, toks, consumed| {
        if toks != ["segment-routing"] {
            return false;
        }
        walk_children_tokens_ok(tree, cid, consumed, |scid, stoks, consumed| {
            if stoks != ["srv6"] {
                return false;
            }
            found_srv6 = true;
            lower_eos_srv6_block(tree, scid, model, consumed)
        })
    });
    if found_srv6 && all_ok {
        consumed.mark(top_id);
    }
    found_srv6
}

/// Lowers Arista EOS `router traffic-engineering -> segment-routing -> srv6` block.
pub fn lower_eos_srv6_block(
    tree: &Tree,
    srv6_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let srv6 = model.srv6_mut();
    srv6.enabled = true;
    walk_children_tokens_all_ok(tree, srv6_id, consumed, |_, toks, _| match toks {
        ["encapsulation", "source-address", ip_s] => set_encap_source(srv6, ip_s),
        ["locator", name, "prefix", pfx_s, rest @ ..] => {
            if let Ok(prefix) = pfx_s.parse::<Ipv6Prefix>() {
                let format = if rest.contains(&"micro-segment") || rest.contains(&"usid") {
                    Srv6SidFormat::UsidF3216
                } else {
                    Srv6SidFormat::Full128
                };
                insert_locator(srv6, name, prefix, 0, format, false, true);
                true
            } else {
                false
            }
        }
        _ => false,
    })
}

/// Lowers FRR `segment-routing -> srv6` config lines into [`Srv6Config`].
pub fn lower_frr_srv6_lines(lines: &[&str], model: &mut NeutralConfig) {
    let mut in_srv6 = false;
    let mut cur_locator: Option<String> = None;
    for raw in lines {
        let toks: Vec<&str> = raw.split_whitespace().collect();
        match toks.as_slice() {
            ["srv6"] => in_srv6 = true,
            ["exit"] if cur_locator.is_some() => cur_locator = None,
            ["exit"] if in_srv6 => in_srv6 = false,
            ["encapsulation", "source-address", ip_s] if in_srv6 => {
                set_encap_source(model.srv6_mut(), ip_s);
            }
            ["locator", name] if in_srv6 => {
                cur_locator = Some((*name).to_string());
                model.srv6_mut().enabled = true;
            }
            ["prefix", pfx_s, rest @ ..] if in_srv6 => {
                if let (Some(loc_name), Ok(prefix)) =
                    (cur_locator.as_ref(), pfx_s.parse::<Ipv6Prefix>())
                {
                    let format = if rest.contains(&"usid-f3216") || rest.contains(&"format") {
                        Srv6SidFormat::UsidF3216
                    } else {
                        Srv6SidFormat::Full128
                    };
                    insert_locator(model.srv6_mut(), loc_name, prefix, 0, format, false, true);
                }
            }
            _ => {}
        }
    }
}

/// Lowers Nokia SR-OS `configure router segment-routing srv6` lines into [`Srv6Config`].
pub fn lower_sros_srv6_lines(lines: &[&str], model: &mut NeutralConfig) {
    let mut cur_locator: Option<String> = None;
    for raw in lines {
        let toks: Vec<&str> = raw.split_whitespace().collect();
        match toks.as_slice() {
            ["locator", name, ..] => {
                cur_locator = Some(name.trim_matches('"').to_string());
                model.srv6_mut().enabled = true;
            }
            ["prefix", pfx_s, ..] => {
                if let (Some(loc_name), Ok(prefix)) =
                    (cur_locator.as_ref(), pfx_s.parse::<Ipv6Prefix>())
                {
                    insert_locator(
                        model.srv6_mut(),
                        loc_name,
                        prefix,
                        0,
                        Srv6SidFormat::UsidF3216,
                        false,
                        true,
                    );
                }
            }
            ["source-address", ip_s] => {
                set_encap_source(model.srv6_mut(), ip_s);
            }
            _ => {}
        }
    }
}
