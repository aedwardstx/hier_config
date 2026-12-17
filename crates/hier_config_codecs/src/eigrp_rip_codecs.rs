//! Bidirectional EIGRP and RIP codec helpers shared across Cisco IOS, Cisco NX-OS,
//! and Arista EOS platform codecs.
//!
//! Handles lowering and canonical emission of:
//! - `router eigrp <asn>` (`network`, `passive-interface`, `eigrp router-id`,
//!   `metric weights`, `redistribute connected|static`, `distance eigrp`)
//! - `router rip` (`version`, `network`, `passive-interface`,
//!   `redistribute connected|static`, `distance`)
//! - Interface `bandwidth <kbps>`, `delay <tens-usec>`, `ip router eigrp <asn>`,
//!   and `ip passive-interface eigrp <asn>`
//!
//! Any unrecognized child statements remain unconsumed in [`ConsumedNodes`] so
//! same-vendor round-trips preserve them losslessly via [`hier_config_ir::ResidualConfig`].

use std::net::Ipv4Addr;

use hier_config_core::{NodeId, Tree};
use hier_config_ir::{
    ConsumedNodes, DEFAULT_EIGRP_EXTERNAL_AD, DEFAULT_EIGRP_INTERNAL_AD,
    DEFAULT_RIP_ADMIN_DISTANCE, DEFAULT_VRF, EigrpInterfaceConfig, EigrpKValues, EigrpNetwork,
    EigrpProcess, Ipv4Prefix, NeutralConfig, NeutralInterface, RenderError, RipProcess,
};

/// Lowers top-level `router eigrp`, `router rip`, and per-interface EIGRP / link
/// metric commands (`bandwidth`, `delay`, `ip router eigrp`, `ip passive-interface eigrp`)
/// from `tree` into `model`, recording consumed nodes in `consumed`.
pub fn lower_eigrp_rip_and_interface_metrics<F>(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: F,
) where
    F: Fn(&str) -> String,
{
    for top_id in tree.arena[tree.root].children.iter() {
        let text = tree.arena[top_id].text.trim();
        if let Some(rest) = text.strip_prefix("interface ") {
            let raw_trimmed = rest.trim();
            if model.interfaces.contains_key(raw_trimmed) {
                lower_interface_eigrp_metrics(tree, top_id, raw_trimmed, model, consumed);
            } else {
                let canonical_name = canonicalize_iface(raw_trimmed);
                lower_interface_eigrp_metrics(tree, top_id, &canonical_name, model, consumed);
            }
        } else if text.starts_with("router eigrp ") {
            lower_eigrp_process(tree, top_id, model, consumed, &canonicalize_iface);
        } else if text == "router rip" || text.starts_with("router rip ") {
            lower_rip_process(tree, top_id, model, consumed, &canonicalize_iface);
        }
    }
}

fn lower_interface_eigrp_metrics(
    tree: &Tree,
    iface_id: NodeId,
    canonical_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(iface) = model.interfaces.get_mut(canonical_name) else {
        return;
    };
    for child_id in tree.arena[iface_id].children.iter() {
        let text = tree.arena[child_id].text.trim();
        if let Some(rest) = text.strip_prefix("bandwidth ") {
            if let Ok(kbps) = rest.trim().parse::<u32>()
                && kbps > 0
            {
                iface
                    .eigrp
                    .get_or_insert_with(EigrpInterfaceConfig::default)
                    .bandwidth_kbps = Some(kbps);
                consumed.mark(child_id);
            }
        } else if let Some(rest) = text.strip_prefix("delay ") {
            if let Ok(delay) = rest.trim().parse::<u32>() {
                iface
                    .eigrp
                    .get_or_insert_with(EigrpInterfaceConfig::default)
                    .delay_tens_usec = Some(delay);
                consumed.mark(child_id);
            }
        } else if let Some(rest) = text.strip_prefix("ip router eigrp ") {
            if let Ok(asn) = rest.trim().parse::<u32>() {
                iface
                    .eigrp
                    .get_or_insert_with(EigrpInterfaceConfig::default)
                    .asn = Some(asn);
                consumed.mark(child_id);
            }
        } else if let Some(rest) = text.strip_prefix("ip passive-interface eigrp ")
            && let Ok(asn) = rest.trim().parse::<u32>()
        {
            let cfg = iface
                .eigrp
                .get_or_insert_with(EigrpInterfaceConfig::default);
            cfg.asn = Some(asn);
            cfg.passive = true;
            consumed.mark(child_id);
        }
    }
}

fn lower_eigrp_process<F>(
    tree: &Tree,
    top_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: &F,
) where
    F: Fn(&str) -> String,
{
    let text = tree.arena[top_id].text.trim();
    let Some(rest) = text.strip_prefix("router eigrp ") else {
        return;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let Ok(asn) = tokens.first().copied().unwrap_or_default().parse::<u32>() else {
        return;
    };
    let top_vrf = match tokens.as_slice() {
        [_] => DEFAULT_VRF.to_string(),
        [_, "vrf", vrf_name] => (*vrf_name).to_string(),
        _ => return,
    };

    consumed.mark(top_id);
    let mut base_proc = EigrpProcess::new(asn);
    base_proc.vrf = top_vrf;
    let mut has_base_children = false;
    let mut vrf_procs: Vec<EigrpProcess> = Vec::new();

    let children: Vec<NodeId> = tree.arena[top_id].children.iter().collect();
    for child_id in children {
        let child_text = tree.arena[child_id].text.trim();
        if let Some(vrf_name) = parse_eigrp_vrf_header(child_text) {
            consumed.mark(child_id);
            let mut vrf_proc = EigrpProcess::new(asn);
            vrf_proc.vrf = vrf_name.to_string();
            for sub_id in tree.arena[child_id].children.iter() {
                let sub_text = tree.arena[sub_id].text.trim();
                if lower_eigrp_child(sub_text, &mut vrf_proc, canonicalize_iface) {
                    consumed.mark(sub_id);
                }
            }
            vrf_procs.push(vrf_proc);
        } else if lower_eigrp_child(child_text, &mut base_proc, canonicalize_iface) {
            has_base_children = true;
            consumed.mark(child_id);
        }
    }

    if has_base_children || vrf_procs.is_empty() {
        model.eigrp_processes.push(base_proc);
    }
    model.eigrp_processes.extend(vrf_procs);
}

fn parse_eigrp_vrf_header(line: &str) -> Option<&str> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["address-family", "ipv4", "vrf", vrf]
        | ["address-family", "ipv4", "unicast", "vrf", vrf]
        | ["vrf", vrf] => Some(*vrf),
        _ => None,
    }
}

fn lower_eigrp_child<F>(line: &str, proc: &mut EigrpProcess, canonicalize_iface: &F) -> bool
where
    F: Fn(&str) -> String,
{
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["eigrp", "router-id", rid] | ["router-id", rid] => {
            if let Ok(ip) = rid.parse::<Ipv4Addr>() {
                proc.router_id = Some(ip);
                return true;
            }
            false
        }
        ["metric", "weights", tos, k1, k2, k3, k4, k5] => {
            if *tos == "0"
                && let (Ok(k1), Ok(k2), Ok(k3), Ok(k4), Ok(k5)) = (
                    k1.parse::<u8>(),
                    k2.parse::<u8>(),
                    k3.parse::<u8>(),
                    k4.parse::<u8>(),
                    k5.parse::<u8>(),
                )
            {
                proc.k_values = EigrpKValues::new(k1, k2, k3, k4, k5);
                return true;
            }
            false
        }
        ["metric", "weights", tos, k1, k2, k3, k4, k5, k6] => {
            if *tos == "0"
                && let (Ok(k1), Ok(k2), Ok(k3), Ok(k4), Ok(k5), Ok(k6)) = (
                    k1.parse::<u8>(),
                    k2.parse::<u8>(),
                    k3.parse::<u8>(),
                    k4.parse::<u8>(),
                    k5.parse::<u8>(),
                    k6.parse::<u8>(),
                )
            {
                proc.k_values = EigrpKValues::new_wide(k1, k2, k3, k4, k5, k6);
                return true;
            }
            false
        }
        ["metric", "rib-scale", scale] => {
            if let Ok(val) = scale.parse::<u8>()
                && val > 0
            {
                proc.rib_scale = Some(val);
                return true;
            }
            false
        }
        ["auto-summary"] => {
            proc.auto_summary = true;
            true
        }
        ["network", rest @ ..] => {
            if let Some(prefix) = parse_network_prefix(rest) {
                let net = EigrpNetwork::new(prefix);
                if !proc.networks.contains(&net) {
                    proc.networks.push(net);
                }
                return true;
            }
            false
        }
        ["passive-interface", "default"] => {
            proc.passive_interface_default = true;
            true
        }
        ["passive-interface", iface @ ..] if !iface.is_empty() => {
            let canonical = canonicalize_iface(&iface.join(" "));
            proc.passive_interfaces.insert(canonical);
            true
        }
        ["no", "passive-interface", iface @ ..] if !iface.is_empty() => {
            let canonical = canonicalize_iface(&iface.join(" "));
            proc.active_interfaces.insert(canonical);
            true
        }
        ["redistribute", "connected"] => {
            proc.redistribute_connected = true;
            true
        }
        ["redistribute", "static"] => {
            proc.redistribute_static = true;
            true
        }
        ["distance", "eigrp", internal, external] => {
            if let (Ok(int_ad), Ok(ext_ad)) = (internal.parse::<u8>(), external.parse::<u8>()) {
                proc.internal_ad = int_ad;
                proc.external_ad = ext_ad;
                return true;
            }
            false
        }
        _ => false,
    }
}

fn lower_rip_process<F>(
    tree: &Tree,
    top_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: &F,
) where
    F: Fn(&str) -> String,
{
    let text = tree.arena[top_id].text.trim();
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let vrf = match tokens.as_slice() {
        ["router", "rip"] => DEFAULT_VRF.to_string(),
        ["router", "rip", "vrf", vrf_name] => (*vrf_name).to_string(),
        _ => return,
    };

    consumed.mark(top_id);
    let mut proc = RipProcess::new();
    proc.vrf = vrf;

    for child_id in tree.arena[top_id].children.iter() {
        let child_text = tree.arena[child_id].text.trim();
        if lower_rip_child(child_text, &mut proc, canonicalize_iface) {
            consumed.mark(child_id);
        }
    }

    model.rip_processes.push(proc);
}

fn lower_rip_child<F>(line: &str, proc: &mut RipProcess, canonicalize_iface: &F) -> bool
where
    F: Fn(&str) -> String,
{
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["version", ver] => {
            if let Ok(v) = ver.parse::<u8>()
                && (v == 1 || v == 2)
            {
                proc.version = v;
                return true;
            }
            false
        }
        ["network", rest @ ..] => {
            if let Some(prefix) = parse_network_prefix(rest) {
                if !proc.networks.contains(&prefix) {
                    proc.networks.push(prefix);
                }
                return true;
            }
            false
        }
        ["passive-interface", "default"] => {
            proc.passive_interface_default = true;
            true
        }
        ["passive-interface", iface @ ..] if !iface.is_empty() => {
            let canonical = canonicalize_iface(&iface.join(" "));
            proc.passive_interfaces.insert(canonical);
            true
        }
        ["no", "passive-interface", iface @ ..] if !iface.is_empty() => {
            let canonical = canonicalize_iface(&iface.join(" "));
            proc.active_interfaces.insert(canonical);
            true
        }
        ["redistribute", "connected"] => {
            proc.redistribute_connected = true;
            true
        }
        ["redistribute", "static"] => {
            proc.redistribute_static = true;
            true
        }
        ["distance", ad] => {
            if let Ok(dist) = ad.parse::<u8>() {
                proc.admin_distance = dist;
                return true;
            }
            false
        }
        ["default-metric", metric] => {
            if let Ok(hops) = metric.parse::<u8>()
                && (1..=16).contains(&hops)
            {
                proc.default_metric = Some(hops);
                return true;
            }
            false
        }
        _ => false,
    }
}

/// Emits per-interface EIGRP and link metric lines (`bandwidth`, `delay`,
/// `ip router eigrp`, `ip passive-interface eigrp`) under `iface_id`.
///
/// # Errors
///
/// Propagates any [`RenderError`] returned while appending tree children.
pub fn emit_interface_eigrp_metrics(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    check_dup: bool,
) -> Result<(), RenderError> {
    let Some(eigrp) = &iface.eigrp else {
        return Ok(());
    };
    if let Some(bw) = eigrp.bandwidth_kbps {
        tree.add_child(iface_id, &format!("bandwidth {bw}"), check_dup, check_dup)?;
    }
    if let Some(delay) = eigrp.delay_tens_usec {
        tree.add_child(iface_id, &format!("delay {delay}"), check_dup, check_dup)?;
    }
    if let Some(asn) = eigrp.asn {
        tree.add_child(
            iface_id,
            &format!("ip router eigrp {asn}"),
            check_dup,
            check_dup,
        )?;
        if eigrp.passive {
            tree.add_child(
                iface_id,
                &format!("ip passive-interface eigrp {asn}"),
                check_dup,
                check_dup,
            )?;
        }
    }
    Ok(())
}

/// Emits all configured [`EigrpProcess`] and [`RipProcess`] stanzas from `model`
/// into `tree`.
///
/// # Errors
///
/// Propagates any [`RenderError`] returned while appending tree nodes.
pub fn emit_eigrp_and_rip_processes(
    tree: &mut Tree,
    model: &NeutralConfig,
    check_dup: bool,
) -> Result<(), RenderError> {
    for proc in &model.eigrp_processes {
        let header = format!("router eigrp {}", proc.asn);
        let router_id = tree.add_child(tree.root, &header, check_dup, check_dup)?;
        let target_id = if proc.vrf == DEFAULT_VRF {
            router_id
        } else {
            tree.add_child(
                router_id,
                &format!("address-family ipv4 vrf {}", proc.vrf),
                check_dup,
                check_dup,
            )?
        };
        emit_eigrp_children(tree, target_id, proc, check_dup)?;
    }

    for proc in &model.rip_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            "router rip".to_string()
        } else {
            format!("router rip vrf {}", proc.vrf)
        };
        let rip_id = tree.add_child(tree.root, &header, check_dup, check_dup)?;
        tree.add_child(
            rip_id,
            &format!("version {}", proc.version),
            check_dup,
            check_dup,
        )?;
        for net in &proc.networks {
            let line = if net.prefix_len() == classful_prefix_len(net.addr()) {
                format!("network {}", net.addr())
            } else {
                format!("network {net}")
            };
            tree.add_child(rip_id, &line, check_dup, check_dup)?;
        }
        if proc.passive_interface_default {
            tree.add_child(rip_id, "passive-interface default", check_dup, check_dup)?;
        }
        for iface in &proc.passive_interfaces {
            tree.add_child(
                rip_id,
                &format!("passive-interface {iface}"),
                check_dup,
                check_dup,
            )?;
        }
        for iface in &proc.active_interfaces {
            tree.add_child(
                rip_id,
                &format!("no passive-interface {iface}"),
                check_dup,
                check_dup,
            )?;
        }
        if proc.redistribute_connected {
            tree.add_child(rip_id, "redistribute connected", check_dup, check_dup)?;
        }
        if proc.redistribute_static {
            tree.add_child(rip_id, "redistribute static", check_dup, check_dup)?;
        }
        if proc.admin_distance != DEFAULT_RIP_ADMIN_DISTANCE {
            tree.add_child(
                rip_id,
                &format!("distance {}", proc.admin_distance),
                check_dup,
                check_dup,
            )?;
        }
        if let Some(metric) = proc.default_metric {
            tree.add_child(
                rip_id,
                &format!("default-metric {metric}"),
                check_dup,
                check_dup,
            )?;
        }
    }

    Ok(())
}

fn emit_eigrp_children(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &EigrpProcess,
    check_dup: bool,
) -> Result<(), RenderError> {
    if let Some(rid) = proc.router_id {
        tree.add_child(
            parent_id,
            &format!("eigrp router-id {rid}"),
            check_dup,
            check_dup,
        )?;
    }
    if !proc.k_values.is_default() {
        let k = proc.k_values;
        let line = if k.k6 != 0 {
            format!(
                "metric weights 0 {} {} {} {} {} {}",
                k.k1, k.k2, k.k3, k.k4, k.k5, k.k6
            )
        } else {
            format!(
                "metric weights 0 {} {} {} {} {}",
                k.k1, k.k2, k.k3, k.k4, k.k5
            )
        };
        tree.add_child(parent_id, &line, check_dup, check_dup)?;
    }
    if let Some(scale) = proc.rib_scale {
        tree.add_child(
            parent_id,
            &format!("metric rib-scale {scale}"),
            check_dup,
            check_dup,
        )?;
    }
    if proc.auto_summary {
        tree.add_child(parent_id, "auto-summary", check_dup, check_dup)?;
    }
    for net in &proc.networks {
        let wildcard = prefix_len_to_wildcard(net.prefix.prefix_len());
        tree.add_child(
            parent_id,
            &format!("network {} {wildcard}", net.prefix.addr()),
            check_dup,
            check_dup,
        )?;
    }
    if proc.passive_interface_default {
        tree.add_child(parent_id, "passive-interface default", check_dup, check_dup)?;
    }
    for iface in &proc.passive_interfaces {
        tree.add_child(
            parent_id,
            &format!("passive-interface {iface}"),
            check_dup,
            check_dup,
        )?;
    }
    for iface in &proc.active_interfaces {
        tree.add_child(
            parent_id,
            &format!("no passive-interface {iface}"),
            check_dup,
            check_dup,
        )?;
    }
    if proc.redistribute_connected {
        tree.add_child(parent_id, "redistribute connected", check_dup, check_dup)?;
    }
    if proc.redistribute_static {
        tree.add_child(parent_id, "redistribute static", check_dup, check_dup)?;
    }
    if proc.internal_ad != DEFAULT_EIGRP_INTERNAL_AD
        || proc.external_ad != DEFAULT_EIGRP_EXTERNAL_AD
    {
        tree.add_child(
            parent_id,
            &format!("distance eigrp {} {}", proc.internal_ad, proc.external_ad),
            check_dup,
            check_dup,
        )?;
    }
    Ok(())
}

fn parse_network_prefix(tokens: &[&str]) -> Option<Ipv4Prefix> {
    match tokens {
        [cidr] if cidr.contains('/') => cidr.parse::<Ipv4Prefix>().ok().map(canonical_ipv4_prefix),
        [ip_str] => {
            let ip = ip_str.parse::<Ipv4Addr>().ok()?;
            let len = classful_prefix_len(ip);
            Ipv4Prefix::new(ip, len).ok().map(canonical_ipv4_prefix)
        }
        [ip_str, mask_or_wildcard] => {
            let ip = ip_str.parse::<Ipv4Addr>().ok()?;
            let mask_ip = mask_or_wildcard.parse::<Ipv4Addr>().ok()?;
            let len = wildcard_to_prefix_len(mask_ip).or_else(|| mask_to_prefix_len(mask_ip))?;
            Ipv4Prefix::new(ip, len).ok().map(canonical_ipv4_prefix)
        }
        _ => None,
    }
}

const fn canonical_ipv4_prefix(prefix: Ipv4Prefix) -> Ipv4Prefix {
    let len = prefix.prefix_len();
    let masked = if len == 0 {
        0
    } else {
        prefix.addr().to_bits() & (u32::MAX << (32 - len))
    };
    match Ipv4Prefix::new(Ipv4Addr::from_bits(masked), len) {
        Ok(p) => p,
        Err(_) => prefix,
    }
}

const fn classful_prefix_len(ip: Ipv4Addr) -> u8 {
    let first = ip.octets()[0];
    if first < 128 {
        8
    } else if first < 192 {
        16
    } else {
        24
    }
}

const fn mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = mask.to_bits();
    let ones = bits.leading_ones();
    let zeros = bits.trailing_zeros();
    if ones + zeros == 32 {
        #[allow(clippy::cast_possible_truncation)]
        Some(ones as u8)
    } else {
        None
    }
}

const fn wildcard_to_prefix_len(wildcard: Ipv4Addr) -> Option<u8> {
    mask_to_prefix_len(Ipv4Addr::from_bits(!wildcard.to_bits()))
}

const fn prefix_len_to_wildcard(len: u8) -> Ipv4Addr {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    Ipv4Addr::from_bits(!mask)
}
