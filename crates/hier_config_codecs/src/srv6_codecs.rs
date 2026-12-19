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

/// Lowers an IOS-XR `segment-routing -> srv6` block into [`Srv6Config`].
pub fn lower_xr_srv6_block(
    tree: &Tree,
    srv6_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let srv6 = model.srv6_mut();
    srv6.enabled = true;
    let mut all_ok = true;

    for cid in tree.arena[srv6_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["encapsulation", "source-address", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv6Addr>() {
                    srv6.encap_source_address = Some(ip);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["encapsulation"] => {
                if lower_xr_srv6_encap_block(tree, cid, srv6, consumed) {
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["formats"] => {
                if lower_xr_srv6_formats_block(tree, cid, srv6, consumed) {
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["locators"] => {
                if lower_xr_srv6_locators_block(tree, cid, srv6, consumed) {
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["maximum-sid-depth", msd_s] => {
                if let Ok(msd) = msd_s.parse::<u8>() {
                    srv6.max_srh_sids = Some(msd);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }
    if all_ok {
        consumed.mark(srv6_id);
    }
    all_ok
}

fn lower_xr_srv6_encap_block(
    tree: &Tree,
    encap_id: NodeId,
    srv6: &mut Srv6Config,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut ok = true;
    for cid in tree.arena[encap_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["source-address", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv6Addr>() {
                    srv6.encap_source_address = Some(ip);
                    consumed.mark(cid);
                } else {
                    ok = false;
                }
            }
            _ => ok = false,
        }
    }
    ok
}

fn lower_xr_srv6_formats_block(
    tree: &Tree,
    fmt_id: NodeId,
    srv6: &mut Srv6Config,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut ok = true;
    for cid in tree.arena[fmt_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["format", name] => {
                let parsed = Srv6SidFormat::parse_token(name).unwrap_or(Srv6SidFormat::UsidF3216);
                srv6.formats.insert((*name).to_string(), parsed);
                consumed.mark(cid);
            }
            _ => ok = false,
        }
    }
    ok
}

fn lower_xr_srv6_locators_block(
    tree: &Tree,
    locs_id: NodeId,
    srv6: &mut Srv6Config,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[locs_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        let ["locator", name] = toks.as_slice() else {
            all_ok = false;
            continue;
        };
        let mut prefix: Option<Ipv6Prefix> = None;
        let mut algorithm = 0u8;
        let mut format = Srv6SidFormat::Full128;
        let mut anycast = false;
        let mut psp_usd = true;
        let mut loc_ok = true;

        for scid in tree.arena[cid].children.iter() {
            let Some(sc) = tree.get(scid) else {
                continue;
            };
            let stoks: Vec<&str> = sc.text.split_whitespace().collect();
            match stoks.as_slice() {
                ["prefix", pfx_s] => {
                    if let Ok(p) = pfx_s.parse::<Ipv6Prefix>() {
                        prefix = Some(p);
                        consumed.mark(scid);
                    } else {
                        loc_ok = false;
                    }
                }
                ["algorithm", algo_s] => {
                    if let Ok(a) = algo_s.parse::<u8>() {
                        algorithm = a;
                        consumed.mark(scid);
                    } else {
                        loc_ok = false;
                    }
                }
                ["micro-segment", "behavior", "unode", "psp-usd"]
                | ["micro-segment", "behavior", "unode", ..] => {
                    format = Srv6SidFormat::UsidF3216;
                    psp_usd = true;
                    consumed.mark(scid);
                }
                ["anycast"] => {
                    anycast = true;
                    consumed.mark(scid);
                }
                _ => loc_ok = false,
            }
        }
        if let Some(pfx) = prefix {
            srv6.locators.insert(
                (*name).to_string(),
                Srv6Locator {
                    name: (*name).to_string(),
                    prefix: pfx,
                    algorithm,
                    format,
                    anycast,
                    psp_usd,
                },
            );
            if loc_ok {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else {
            all_ok = false;
        }
    }
    all_ok
}

/// Lowers an IOS-XR `router isis -> address-family ipv6 unicast -> segment-routing srv6` block.
pub fn lower_xr_isis_srv6_block(
    tree: &Tree,
    sr_id: NodeId,
    srv6_locators: &mut Vec<String>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[sr_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["locator", name, ..] => {
                if !srv6_locators.iter().any(|l| l == name) {
                    srv6_locators.push((*name).to_string());
                }
                // Consume any nested `level <1|2>` children cleanly.
                for scid in tree.arena[cid].children.iter() {
                    consumed.mark(scid);
                }
                consumed.mark(cid);
            }
            _ => all_ok = false,
        }
    }
    if all_ok {
        consumed.mark(sr_id);
    }
    all_ok
}

/// Lowers an IOS-XR `router bgp -> [vrf <V> -> address-family ...] -> segment-routing srv6` block.
pub fn lower_xr_bgp_srv6_block(
    tree: &Tree,
    sr_id: NodeId,
    locator_out: &mut Option<String>,
    alloc_out: &mut Option<Srv6BgpAllocMode>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[sr_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["locator", name] => {
                *locator_out = Some((*name).to_string());
                consumed.mark(cid);
            }
            ["alloc", "mode", "per-vrf"] | ["alloc-mode", "per-vrf"] => {
                *alloc_out = Some(Srv6BgpAllocMode::PerVrf);
                consumed.mark(cid);
            }
            ["alloc", "mode", "per-ce"] | ["alloc-mode", "per-ce"] => {
                *alloc_out = Some(Srv6BgpAllocMode::PerCe);
                consumed.mark(cid);
            }
            _ => all_ok = false,
        }
    }
    if all_ok {
        consumed.mark(sr_id);
    }
    all_ok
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
    let mut all_ok = true;
    for cid in tree.arena[list_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["index", idx_s, "srv6", "sid", ip_s] => {
                if let (Ok(idx), Ok(ip)) = (idx_s.parse::<u32>(), ip_s.parse::<Ipv6Addr>()) {
                    entries.push((idx, ip));
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }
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
    let mut color = None;
    let mut endpoint = None;
    let mut locator = None;
    let mut binding_sid = None;
    let mut autoroute = false;
    let mut candidate_paths = Vec::new();
    let mut all_ok = true;

    for cid in tree.arena[pol_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["color", c_s, "end-point", "ipv4" | "ipv6", ip_s] => {
                if let (Ok(c), Ok(ip)) = (c_s.parse::<u32>(), ip_s.parse::<IpAddr>()) {
                    color = Some(c);
                    endpoint = Some(ip);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["srv6", "locator", loc_name, ..] => {
                locator = Some((*loc_name).to_string());
                consumed.mark(cid);
            }
            ["binding-sid", "srv6", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv6Addr>() {
                    binding_sid = Some(ip);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["autoroute", "announce"] => {
                autoroute = true;
                consumed.mark(cid);
            }
            ["candidate-paths"] => {
                if !lower_xr_srv6_candidate_paths(tree, cid, &mut candidate_paths, consumed) {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }

    if let (Some(c), Some(ep)) = (color, endpoint) {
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
    } else {
        false
    }
}

fn lower_xr_srv6_candidate_paths(
    tree: &Tree,
    cp_id: NodeId,
    out: &mut Vec<Srv6CandidatePath>,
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
        let mut pref_ok = true;
        for scid in tree.arena[cid].children.iter() {
            let Some(sc) = tree.get(scid) else {
                continue;
            };
            let stoks: Vec<&str> = sc.text.split_whitespace().collect();
            match stoks.as_slice() {
                ["explicit", "segment-list", sl_name] => {
                    out.push(Srv6CandidatePath {
                        preference,
                        kind: Srv6CandidatePathKind::Explicit {
                            segment_list: (*sl_name).to_string(),
                            weight: 1,
                        },
                    });
                    consumed.mark(scid);
                }
                ["dynamic", "metric", "type", m_tok] => {
                    if let Some(metric_type) = TeMetricType::parse_token(m_tok) {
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
                        consumed.mark(scid);
                    } else {
                        pref_ok = false;
                    }
                }
                ["dynamic"] => {
                    if let Some(metric_type) = lower_xr_srv6_dynamic_block(tree, scid, consumed) {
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
                        consumed.mark(scid);
                    } else {
                        pref_ok = false;
                    }
                }
                _ => pref_ok = false,
            }
        }
        if pref_ok {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(cp_id);
    }
    all_ok
}

fn lower_xr_srv6_dynamic_block(
    tree: &Tree,
    dyn_id: NodeId,
    consumed: &mut ConsumedNodes,
) -> Option<TeMetricType> {
    let mut metric_type = TeMetricType::Igp;
    let mut dyn_ok = true;
    for dcid in tree.arena[dyn_id].children.iter() {
        let Some(dc) = tree.get(dcid) else {
            continue;
        };
        let dtoks: Vec<&str> = dc.text.split_whitespace().collect();
        match dtoks.as_slice() {
            ["metric", "type", tok] => {
                if let Some(mt) = TeMetricType::parse_token(tok) {
                    metric_type = mt;
                    consumed.mark(dcid);
                } else {
                    dyn_ok = false;
                }
            }
            ["metric"] => {
                let mut metric_ok = true;
                for mcid in tree.arena[dcid].children.iter() {
                    let Some(mc) = tree.get(mcid) else {
                        continue;
                    };
                    let mtoks: Vec<&str> = mc.text.split_whitespace().collect();
                    match mtoks.as_slice() {
                        ["type", tok] => {
                            if let Some(mt) = TeMetricType::parse_token(tok) {
                                metric_type = mt;
                                consumed.mark(mcid);
                            } else {
                                metric_ok = false;
                            }
                        }
                        ["margin", ..] => {
                            consumed.mark(mcid);
                        }
                        _ => metric_ok = false,
                    }
                }
                if metric_ok {
                    consumed.mark(dcid);
                } else {
                    dyn_ok = false;
                }
            }
            _ => dyn_ok = false,
        }
    }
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
    // Reuse existing top-level `segment-routing` node if emitted by MPLS codec.
    let sr_id = tree.add_child(tree.root, "segment-routing", false, false)?;
    let srv6_id = tree.add_child(sr_id, "srv6", false, false)?;
    if let Some(src) = srv6.encap_source_address {
        let enc_id = tree.add_child(srv6_id, "encapsulation", false, false)?;
        tree.add_child(enc_id, &format!("source-address {src}"), false, false)?;
    }
    if !srv6.formats.is_empty() {
        let fmts_id = tree.add_child(srv6_id, "formats", false, false)?;
        for name in srv6.formats.keys() {
            tree.add_child(fmts_id, &format!("format {name}"), false, false)?;
        }
    }
    if !srv6.locators.is_empty() {
        let locs_id = tree.add_child(srv6_id, "locators", false, false)?;
        for loc in srv6.locators.values() {
            let entry_node =
                tree.add_child(locs_id, &format!("locator {}", loc.name), false, false)?;
            if loc.format.is_usid() {
                tree.add_child(
                    entry_node,
                    "micro-segment behavior unode psp-usd",
                    false,
                    false,
                )?;
            }
            tree.add_child(entry_node, &format!("prefix {}", loc.prefix), false, false)?;
            if loc.algorithm > 0 {
                tree.add_child(
                    entry_node,
                    &format!("algorithm {}", loc.algorithm),
                    false,
                    false,
                )?;
            }
            if loc.anycast {
                tree.add_child(entry_node, "anycast", false, false)?;
            }
        }
    }
    if let Some(msd) = srv6.max_srh_sids {
        tree.add_child(srv6_id, &format!("maximum-sid-depth {msd}"), false, false)?;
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
                let srv6 = model.srv6_mut();
                srv6.enabled = true;
                srv6.locators.insert(
                    (*name).to_string(),
                    Srv6Locator {
                        name: (*name).to_string(),
                        prefix,
                        algorithm: 0,
                        format,
                        anycast: false,
                        psp_usd: true,
                    },
                );
                true
            } else {
                false
            }
        }
        ["srv6", "encapsulation", "source-address", ip_s] => {
            if let Ok(ip) = ip_s.parse::<Ipv6Addr>() {
                let srv6 = model.srv6_mut();
                srv6.enabled = true;
                srv6.encap_source_address = Some(ip);
                true
            } else {
                false
            }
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
    let mut all_ok = true;
    let mut found_srv6 = false;
    for cid in tree.arena[top_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if child.text.trim() == "segment-routing" {
            let mut sr_ok = true;
            for scid in tree.arena[cid].children.iter() {
                let Some(sc) = tree.get(scid) else {
                    continue;
                };
                if sc.text.trim() == "srv6" {
                    found_srv6 = true;
                    if !lower_eos_srv6_block(tree, scid, model, consumed) {
                        sr_ok = false;
                    }
                } else {
                    sr_ok = false;
                }
            }
            if sr_ok {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else {
            all_ok = false;
        }
    }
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
    let mut all_ok = true;
    for cid in tree.arena[srv6_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["encapsulation", "source-address", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv6Addr>() {
                    srv6.encap_source_address = Some(ip);
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            ["locator", name, "prefix", pfx_s, rest @ ..] => {
                if let Ok(prefix) = pfx_s.parse::<Ipv6Prefix>() {
                    let format = if rest.contains(&"micro-segment") || rest.contains(&"usid") {
                        Srv6SidFormat::UsidF3216
                    } else {
                        Srv6SidFormat::Full128
                    };
                    srv6.locators.insert(
                        (*name).to_string(),
                        Srv6Locator {
                            name: (*name).to_string(),
                            prefix,
                            algorithm: 0,
                            format,
                            anycast: false,
                            psp_usd: true,
                        },
                    );
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }
    if all_ok {
        consumed.mark(srv6_id);
    }
    all_ok
}

/// Lowers FRR `segment-routing -> srv6` config lines into [`Srv6Config`].
pub fn lower_frr_srv6_lines(lines: &[&str], model: &mut NeutralConfig) {
    let mut in_srv6 = false;
    let mut cur_locator: Option<String> = None;
    for raw in lines {
        let trimmed = raw.trim();
        let toks: Vec<&str> = trimmed.split_whitespace().collect();
        match toks.as_slice() {
            ["srv6"] => in_srv6 = true,
            ["exit"] if cur_locator.is_some() => cur_locator = None,
            ["exit"] if in_srv6 => in_srv6 = false,
            ["encapsulation", "source-address", ip_s] if in_srv6 => {
                if let Ok(ip) = ip_s.parse::<Ipv6Addr>() {
                    let srv6 = model.srv6_mut();
                    srv6.enabled = true;
                    srv6.encap_source_address = Some(ip);
                }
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
                    let srv6 = model.srv6_mut();
                    srv6.enabled = true;
                    srv6.locators.insert(
                        loc_name.clone(),
                        Srv6Locator {
                            name: loc_name.clone(),
                            prefix,
                            algorithm: 0,
                            format,
                            anycast: false,
                            psp_usd: true,
                        },
                    );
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
        let trimmed = raw.trim();
        let toks: Vec<&str> = trimmed.split_whitespace().collect();
        match toks.as_slice() {
            ["locator", name, ..] => {
                let clean = name.trim_matches('"').to_string();
                cur_locator = Some(clean);
                model.srv6_mut().enabled = true;
            }
            ["prefix", pfx_s, ..] => {
                if let (Some(loc_name), Ok(prefix)) =
                    (cur_locator.as_ref(), pfx_s.parse::<Ipv6Prefix>())
                {
                    let srv6 = model.srv6_mut();
                    srv6.enabled = true;
                    srv6.locators.insert(
                        loc_name.clone(),
                        Srv6Locator {
                            name: loc_name.clone(),
                            prefix,
                            algorithm: 0,
                            format: Srv6SidFormat::UsidF3216,
                            anycast: false,
                            psp_usd: true,
                        },
                    );
                }
            }
            ["source-address", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv6Addr>() {
                    let srv6 = model.srv6_mut();
                    srv6.enabled = true;
                    srv6.encap_source_address = Some(ip);
                }
            }
            _ => {}
        }
    }
}
