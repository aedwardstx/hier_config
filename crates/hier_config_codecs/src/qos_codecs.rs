//! Bidirectional `QoS` `policy-map` lowering and emission for Cisco IOS, Arista EOS,
//! Cisco NX-OS, and Cisco IOS-XR.

use crate::platforms::ios_family::Emitter;
use hier_config_core::Tree;
use hier_config_ir::{
    ConsumedNodes, NeutralConfig, QosPolicyClass, QosPolicyMap, RenderError, StructureId,
    StructureKind, StructureRef, format_dscp_value, parse_dscp_value,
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

fn lower_qos_policy_class_leaf(
    line: &str,
    pm_name: &str,
    cls: &mut QosPolicyClass,
    refs: &mut Vec<StructureRef>,
) -> bool {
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
            refs.push(StructureRef {
                target: StructureId::new(StructureKind::QosPolicyMap, *child),
                context: format!("policy-map {pm_name} class {}", cls.class_name),
                line_text: Some(line.to_string()),
            });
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
pub(crate) fn lower_qos_policy_maps(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    refs: &mut Vec<StructureRef>,
) {
    for top_id in tree.arena[tree.root].children.iter() {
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
        let mut local_refs = Vec::new();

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
            let mut cls = QosPolicyClass::new(class_name.clone());
            if !class_name.eq_ignore_ascii_case("class-default") {
                local_refs.push(StructureRef {
                    target: StructureId::new(StructureKind::QosClassMap, &class_name),
                    context: format!("policy-map {pm_name}"),
                    line_text: Some(cline.to_string()),
                });
            }
            let mut class_ok = true;
            let mut class_children = Vec::new();
            for aid in tree.arena[cid].children.iter() {
                let aline = tree.arena[aid].text.trim();
                if lower_qos_policy_class_leaf(aline, &pm_name, &mut cls, &mut local_refs) {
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
            refs.extend(local_refs);
            model.services_mut().qos_policy_maps.insert(pm_name, pm);
        }
    }
}

/// Emits modeled [`QosPolicyMap`] entries as IOS/EOS/NX-OS/XR `policy-map <name>` stanzas.
///
/// # Errors
///
/// Returns [`RenderError`] if tree emission fails.
pub(crate) fn emit_qos_policy_maps(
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
            } else if cls.priority {
                e.line(cid, "priority")?;
            }
            if let Some(kbps) = cls.bandwidth_kbps {
                e.line(cid, &format!("bandwidth {kbps}"))?;
            }
            if let Some(pct) = cls.bandwidth_percent {
                e.line(cid, &format!("bandwidth percent {pct}"))?;
            }
            if let Some(bps) = cls.shape_average_bps {
                e.line(cid, &format!("shape average {bps}"))?;
            }
            if let Some(cir) = cls.police_cir_bps {
                e.line(cid, &format!("police cir {cir}"))?;
            }
            if let Some(dscp) = cls.set_dscp {
                e.line(cid, &format!("set dscp {}", format_dscp_value(dscp)))?;
            }
            if let Some(cos) = cls.set_cos {
                e.line(cid, &format!("set cos {cos}"))?;
            }
            if let Some(pkts) = cls.queue_limit_packets {
                e.line(cid, &format!("queue-limit {pkts}"))?;
            }
            if let Some(child) = &cls.service_policy {
                e.line(cid, &format!("service-policy {child}"))?;
            }
        }
        if is_xr {
            e.line(parent, "end-policy-map")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{PlatformId, codec_for_platform, device_from_text, render_tree};
    use hier_config_core::Platform;
    use hier_config_ir::{LoweringOptions, RenderMode, lower_tree_with_codec};

    #[test]
    fn qos_policy_map_roundtrips_losslessly_across_ios_eos_nxos_xr() {
        let cfg = "\
hostname qos-r1
policy-map WAN_OUT
 class VOICE
  priority 1000
  police cir 2000000
  set dscp ef
  set cos 5
 class BULK
  bandwidth percent 30
  shape average 50000000
  queue-limit 256
 class class-default
  bandwidth 5000
";
        for platform in [
            Platform::CiscoIos,
            Platform::AristaEos,
            Platform::CiscoNxos,
            Platform::CiscoXr,
        ] {
            let dev = device_from_text(
                PlatformId::BuiltIn(platform),
                cfg,
                LoweringOptions::default(),
            )
            .expect("lower");
            assert!(
                dev.residual.is_empty(),
                "expected zero residual on {platform:?}, got {} lines",
                dev.residual.tree.len()
            );
            let pm = &dev.neutral.qos_policy_maps().expect("qos_policy_maps")["WAN_OUT"];
            assert_eq!(pm.classes.len(), 3);
            assert_eq!(pm.classes[0].class_name, "VOICE");
            assert!(pm.classes[0].priority);
            assert_eq!(pm.classes[0].priority_kbps, Some(1000));
            assert_eq!(pm.classes[0].police_cir_bps, Some(2_000_000));
            assert_eq!(pm.classes[0].set_dscp, Some(46));
            assert_eq!(pm.classes[0].set_cos, Some(5));
            assert_eq!(pm.classes[1].bandwidth_percent, Some(30));
            assert_eq!(pm.classes[1].shape_average_bps, Some(50_000_000));
            assert_eq!(pm.classes[1].queue_limit_packets, Some(256));
            assert_eq!(pm.classes[2].bandwidth_kbps, Some(5000));

            let rendered = render_tree(&dev, platform, RenderMode::Strict).expect("render");
            let codec = codec_for_platform(platform).expect("codec");
            let relowered = lower_tree_with_codec(&rendered.tree, codec).expect("relower");
            assert_eq!(
                dev.neutral, relowered.neutral,
                "roundtrip mismatch on {platform:?}"
            );
        }
    }
}
