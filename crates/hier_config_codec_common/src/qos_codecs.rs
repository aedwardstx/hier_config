//! Bidirectional `QoS` `policy-map` lowering and emission for Cisco IOS, Arista EOS,
//! Cisco NX-OS, and Cisco IOS-XR.

use crate::cli_helpers::Emitter;
use hier_config_core::Tree;
use hier_config_ir::{
    ConsumedNodes, NeutralConfig, QosPolicyClass, QosPolicyMap, RenderError, StructureId,
    StructureKind, format_dscp_value, parse_dscp_value,
};

fn parse_rate_bps(tokens: &[&str]) -> Option<u64> {
    match tokens {
        [val] => val.parse::<u64>().ok(),
        [val, unit] => {
            let n = val.parse::<u64>().ok()?;
            match unit.to_ascii_lowercase().as_str() {
                "bps" => Some(n),
                "kbps" | "k" => n.checked_mul(1_000),
                "mbps" | "m" => n.checked_mul(1_000_000),
                "gbps" | "g" => n.checked_mul(1_000_000_000),
                _ => None,
            }
        }
        _ => None,
    }
}

fn lower_qos_policy_class_leaf(line: &str, cls: &mut QosPolicyClass) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["priority"] | ["priority", "level", "1"] => {
            cls.priority = true;
            true
        }
        ["priority", val] => {
            if let Ok(kbps) = val.parse::<u64>() {
                cls.priority = true;
                cls.priority_kbps = Some(kbps);
                true
            } else {
                false
            }
        }
        ["bandwidth", val] => val.parse::<u64>().is_ok_and(|kbps| {
            cls.bandwidth_kbps = Some(kbps);
            true
        }),
        ["bandwidth", "percent", val] => val.parse::<u8>().is_ok_and(|pct| {
            cls.bandwidth_percent = Some(pct);
            true
        }),
        ["shape", "average", rest @ ..] => parse_rate_bps(rest).is_some_and(|bps| {
            cls.shape_average_bps = Some(bps);
            true
        }),
        ["police", "cir" | "rate", rest @ ..] => parse_rate_bps(rest).is_some_and(|bps| {
            cls.police_cir_bps = Some(bps);
            true
        }),
        ["police", val] => val.parse::<u64>().is_ok_and(|bps| {
            cls.police_cir_bps = Some(bps);
            true
        }),
        ["set", "dscp", tok] | ["set", "ip", "dscp", tok] => {
            parse_dscp_value(tok).is_some_and(|v| {
                cls.set_dscp = Some(v);
                true
            })
        }
        ["set", "cos", val] => val.parse::<u8>().ok().filter(|&v| v <= 7).is_some_and(|v| {
            cls.set_cos = Some(v);
            true
        }),
        ["queue-limit", val] | ["queue-limit", val, "packets"] => {
            val.parse::<u32>().is_ok_and(|pkts| {
                cls.queue_limit_packets = Some(pkts);
                true
            })
        }
        ["service-policy", child] => {
            cls.service_policy = Some((*child).to_string());
            true
        }
        ["!"] => true,
        _ => false,
    }
}

/// Lowers top-level `QoS` `policy-map <name>` stanzas across IOS, EOS, NX-OS, and IOS-XR.
///
/// Intentionally skips non-QoS `policy-map type inspect|pbr|control-plane|...` stanzas so
/// ZBFW and PBR codecs remain unaffected. Also leaves any `policy-map` containing unmodeled
/// actions in `ResidualConfig` for lossless same-vendor round-trips.
pub fn lower_qos_policy_maps_indexed(
    tree: &Tree,
    index: &crate::codec_util::TreeSectionIndex,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for &top_id in &index.policy_maps {
        if consumed.is_consumed(top_id) {
            continue;
        }
        let text = tree.arena[top_id].text.trim();
        let tokens: Vec<&str> = text.split_whitespace().collect();
        let pm_name = match tokens.as_slice() {
            ["policy-map", name] if *name != "type" => (*name).to_string(),
            ["policy-map", "type", "qos", name] => (*name).to_string(),
            _ => continue,
        };

        let mut pm = QosPolicyMap::new(pm_name.clone());
        let mut all_ok = true;
        let mut to_consume = Vec::new();

        for cid in tree.arena[top_id].children.iter() {
            let cline = tree.arena[cid].text.trim();
            if cline == "end-policy-map" || cline == "!" {
                to_consume.push(cid);
                continue;
            }
            let ctoks: Vec<&str> = cline.split_whitespace().collect();
            let class_name = match ctoks.as_slice() {
                ["class", name] if *name != "type" => (*name).to_string(),
                ["class", "type", "qos", name] => (*name).to_string(),
                _ => {
                    all_ok = false;
                    continue;
                }
            };
            let mut cls = QosPolicyClass::new(class_name);
            let mut class_ok = true;
            let mut class_children = Vec::new();
            for aid in tree.arena[cid].children.iter() {
                let aline = tree.arena[aid].text.trim();
                if lower_qos_policy_class_leaf(aline, &mut cls) {
                    class_children.push(aid);
                } else {
                    class_ok = false;
                }
            }
            if class_ok {
                to_consume.push(cid);
                to_consume.extend(class_children);
                pm.classes.push(cls);
            } else {
                all_ok = false;
            }
        }

        if all_ok {
            consumed.record_definition(
                StructureId::new(StructureKind::QosPolicyMap, &pm_name),
                top_id,
            );
            consumed.mark(top_id);
            for nid in to_consume {
                consumed.mark(nid);
            }
            model.services_mut().qos_policy_maps.insert(pm_name, pm);
        }
    }
}

/// Emits modeled [`QosPolicyMap`] entries as IOS/EOS/NX-OS/XR `policy-map <name>` stanzas.
///
/// # Errors
///
/// Returns [`RenderError`] if tree emission fails.
pub fn emit_qos_policy_maps(
    tree: &mut Tree,
    model: &NeutralConfig,
    use_ordered: bool,
    is_xr: bool,
) -> Result<(), RenderError> {
    let Some(policy_maps) = model.services.as_deref().map(|s| &s.qos_policy_maps) else {
        return Ok(());
    };
    let mut e = Emitter::new(tree, use_ordered);
    for pm in policy_maps.values() {
        let parent = e.line(e.tree.root, &format!("policy-map {}", pm.name))?;
        for cls in &pm.classes {
            let cid = e.line(parent, &format!("class {}", cls.class_name))?;
            if let Some(kbps) = cls.priority_kbps {
                e.line(cid, &format!("priority {kbps}"))?;
            } else {
                e.flag(cid, cls.priority, "priority")?;
            }
            e.opt(cid, cls.bandwidth_kbps, "bandwidth")?;
            e.opt(cid, cls.bandwidth_percent, "bandwidth percent")?;
            e.opt(cid, cls.shape_average_bps, "shape average")?;
            e.opt(cid, cls.police_cir_bps, "police cir")?;
            e.opt(cid, cls.set_dscp.map(format_dscp_value), "set dscp")?;
            e.opt(cid, cls.set_cos, "set cos")?;
            e.opt(cid, cls.queue_limit_packets, "queue-limit")?;
            e.opt_str(cid, cls.service_policy.as_deref(), "service-policy")?;
        }
        e.flag(parent, is_xr, "end-policy-map")?;
    }
    Ok(())
}
