//! Baseline bidirectional [`PlatformCodec`] implementations for remaining platforms:
//!
//! - [`NokiaSrlCodec`] (`Platform::NokiaSrl`)
//! - [`ArubaAoscxCodec`] (`Platform::ArubaAoscx`)
//! - [`HpProcurveCodec`] (`Platform::HpProcurve`)
//! - [`HpComware5Codec`] (`Platform::HpComware5`)
//! - [`HuaweiVrpCodec`] (`Platform::HuaweiVrp`)
//! - [`RuckusFastironCodec`] (`Platform::RuckusFastiron`)
//! - [`GenericCodec`] (`Platform::Generic`)
//!
//! Each codec lowers and emits hostname plus core interface attributes while
//! preserving all vendor-specific commands losslessly in [`hier_config_ir::ResidualConfig`].

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::primitives::{Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{NeutralConfig, NeutralInterface, StructureId, StructureKind};
use std::net::Ipv4Addr;

// ---------------------------------------------------------------------------
// Public codec types and static instances
// ---------------------------------------------------------------------------

/// Baseline [`PlatformCodec`] for Nokia SR Linux (`Platform::NokiaSrl`).
#[derive(Debug, Clone, Copy, Default)]
pub struct NokiaSrlCodec;

/// Shared static [`NokiaSrlCodec`] instance.
pub static NOKIA_SRL_CODEC: NokiaSrlCodec = NokiaSrlCodec;

/// Baseline [`PlatformCodec`] for Aruba AOS-CX (`Platform::ArubaAoscx`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ArubaAoscxCodec;

/// Shared static [`ArubaAoscxCodec`] instance.
pub static ARUBA_AOSCX_CODEC: ArubaAoscxCodec = ArubaAoscxCodec;

/// Baseline [`PlatformCodec`] for HP `ProCurve` (`Platform::HpProcurve`).
#[derive(Debug, Clone, Copy, Default)]
pub struct HpProcurveCodec;

/// Shared static [`HpProcurveCodec`] instance.
pub static HP_PROCURVE_CODEC: HpProcurveCodec = HpProcurveCodec;

/// Baseline [`PlatformCodec`] for HP Comware 5 (`Platform::HpComware5`).
#[derive(Debug, Clone, Copy, Default)]
pub struct HpComware5Codec;

/// Shared static [`HpComware5Codec`] instance.
pub static HP_COMWARE5_CODEC: HpComware5Codec = HpComware5Codec;

/// Baseline [`PlatformCodec`] for Huawei VRP (`Platform::HuaweiVrp`).
#[derive(Debug, Clone, Copy, Default)]
pub struct HuaweiVrpCodec;

/// Shared static [`HuaweiVrpCodec`] instance.
pub static HUAWEI_VRP_CODEC: HuaweiVrpCodec = HuaweiVrpCodec;

/// Baseline [`PlatformCodec`] for Ruckus `FastIron` (`Platform::RuckusFastiron`).
#[derive(Debug, Clone, Copy, Default)]
pub struct RuckusFastironCodec;

/// Shared static [`RuckusFastironCodec`] instance.
pub static RUCKUS_FASTIRON_CODEC: RuckusFastironCodec = RuckusFastironCodec;

/// Baseline [`PlatformCodec`] for Generic configurations (`Platform::Generic`).
#[derive(Debug, Clone, Copy, Default)]
pub struct GenericCodec;

/// Shared static [`GenericCodec`] instance.
pub static GENERIC_CODEC: GenericCodec = GenericCodec;

// ---------------------------------------------------------------------------
// Nokia SR Linux (set-style)
// ---------------------------------------------------------------------------

impl PlatformCodec for NokiaSrlCodec {
    fn platform(&self) -> Platform {
        Platform::NokiaSrl
    }

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        let mut out = Tree::new(tree.driver.clone());
        for child_id in tree.arena[tree.root].children.iter() {
            let Some(node) = tree.get(child_id) else {
                continue;
            };
            let trimmed = node.text.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            out.add_child(out.root, trimmed, false, false)?;
        }
        Ok(out)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let Some(node) = canonical_tree.get(child_id) else {
                continue;
            };
            if !node.is_leaf() {
                continue;
            }
            let text = node.text.trim();
            if lower_nokia_srl_line(text, &mut model) {
                consumed.mark(child_id);
            }
        }
        Ok(model)
    }

    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::NokiaSrl);
        if let Some(hostname) = &model.hostname {
            tree.add_child(
                tree.root,
                &format!("set system name host-name {hostname}"),
                false,
                false,
            )?;
        }
        for iface in model.interfaces.values() {
            let (base, sub) = split_srl_interface_name(&iface.name);
            if let Some(desc) = &iface.description {
                let line = match sub {
                    Some(idx) => {
                        format!("set interface {base} subinterface {idx} description {desc}")
                    }
                    None => format!("set interface {base} description {desc}"),
                };
                tree.add_child(tree.root, &line, false, false)?;
            }
            if !iface.enabled {
                let line = match sub {
                    Some(idx) => {
                        format!("set interface {base} subinterface {idx} admin-state disable")
                    }
                    None => format!("set interface {base} admin-state disable"),
                };
                tree.add_child(tree.root, &line, false, false)?;
            }
            let sub_idx = sub.unwrap_or("0");
            for addr in &iface.ipv4_addresses {
                tree.add_child(
                    tree.root,
                    &format!("set interface {base} subinterface {sub_idx} ipv4 address {addr}"),
                    false,
                    false,
                )?;
            }
            for addr in &iface.ipv6_addresses {
                tree.add_child(
                    tree.root,
                    &format!("set interface {base} subinterface {sub_idx} ipv6 address {addr}"),
                    false,
                    false,
                )?;
            }
        }
        Ok(tree)
    }
}

fn split_srl_interface_name(name: &str) -> (&str, Option<&str>) {
    match name.split_once('.') {
        Some((base, idx)) if idx.chars().all(|c| c.is_ascii_digit()) => (base, Some(idx)),
        _ => (name, None),
    }
}

fn ensure_iface<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut NeutralInterface {
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Interface, name));
    model
        .interfaces
        .entry(name.to_string())
        .or_insert_with(|| NeutralInterface::new(name))
}

fn lower_nokia_srl_line(text: &str, model: &mut NeutralConfig) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    match tokens.as_slice() {
        ["set", "system", "name", "host-name", host] => {
            model.hostname = Some((*host).to_string());
            true
        }
        ["set", "interface", iface, "admin-state", "disable"] => {
            ensure_iface(model, iface).enabled = false;
            true
        }
        ["set", "interface", iface, "description", ..] => {
            if let Some(desc) = text.split_once(" description ").map(|(_, d)| d.trim()) {
                ensure_iface(model, iface).description = Some(desc.to_string());
                return true;
            }
            false
        }
        [
            "set",
            "interface",
            iface,
            "subinterface",
            idx,
            "admin-state",
            "disable",
        ] => {
            let logical = format!("{iface}.{idx}");
            ensure_iface(model, &logical).enabled = false;
            true
        }
        [
            "set",
            "interface",
            iface,
            "subinterface",
            idx,
            "description",
            ..,
        ] => {
            if let Some(desc) = text.split_once(" description ").map(|(_, d)| d.trim()) {
                let logical = format!("{iface}.{idx}");
                ensure_iface(model, &logical).description = Some(desc.to_string());
                return true;
            }
            false
        }
        [
            "set",
            "interface",
            iface,
            "subinterface",
            idx,
            "ipv4",
            "address",
            cidr,
        ] => {
            if let Ok(prefix) = cidr.parse::<Ipv4Prefix>() {
                let logical = format!("{iface}.{idx}");
                ensure_iface(model, &logical).ipv4_addresses.push(prefix);
                true
            } else {
                false
            }
        }
        [
            "set",
            "interface",
            iface,
            "subinterface",
            idx,
            "ipv6",
            "address",
            cidr,
        ] => {
            if let Ok(prefix) = cidr.parse::<Ipv6Prefix>() {
                let logical = format!("{iface}.{idx}");
                ensure_iface(model, &logical).ipv6_addresses.push(prefix);
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Shared hierarchical baseline engine for CLI-stanza platforms
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Ipv4Format {
    Cidr,
    Mask,
}

#[derive(Debug, Clone, Copy)]
enum QuoteStyle {
    Plain,
    Quoted,
}

#[derive(Debug, Clone, Copy)]
struct HierarchicalSyntax {
    platform: Platform,
    hostname_kw: &'static str,
    hostname_quote: QuoteStyle,
    desc_kw: &'static str,
    desc_quote: QuoteStyle,
    disable_kw: &'static str,
    enable_kw: &'static str,
    ipv4_format: Ipv4Format,
    supports_ipv6: bool,
    supports_mtu: bool,
}

const ARUBA_AOSCX_SYNTAX: HierarchicalSyntax = HierarchicalSyntax {
    platform: Platform::ArubaAoscx,
    hostname_kw: "hostname",
    hostname_quote: QuoteStyle::Plain,
    desc_kw: "description",
    desc_quote: QuoteStyle::Plain,
    disable_kw: "shutdown",
    enable_kw: "no shutdown",
    ipv4_format: Ipv4Format::Cidr,
    supports_ipv6: true,
    supports_mtu: true,
};

const HP_PROCURVE_SYNTAX: HierarchicalSyntax = HierarchicalSyntax {
    platform: Platform::HpProcurve,
    hostname_kw: "hostname",
    hostname_quote: QuoteStyle::Quoted,
    desc_kw: "name",
    desc_quote: QuoteStyle::Quoted,
    disable_kw: "disable",
    enable_kw: "enable",
    ipv4_format: Ipv4Format::Mask,
    supports_ipv6: false,
    supports_mtu: false,
};

const HP_COMWARE5_SYNTAX: HierarchicalSyntax = HierarchicalSyntax {
    platform: Platform::HpComware5,
    hostname_kw: "sysname",
    hostname_quote: QuoteStyle::Plain,
    desc_kw: "description",
    desc_quote: QuoteStyle::Plain,
    disable_kw: "shutdown",
    enable_kw: "undo shutdown",
    ipv4_format: Ipv4Format::Mask,
    supports_ipv6: false,
    supports_mtu: true,
};

const HUAWEI_VRP_SYNTAX: HierarchicalSyntax = HierarchicalSyntax {
    platform: Platform::HuaweiVrp,
    hostname_kw: "sysname",
    hostname_quote: QuoteStyle::Plain,
    desc_kw: "description",
    desc_quote: QuoteStyle::Plain,
    disable_kw: "shutdown",
    enable_kw: "undo shutdown",
    ipv4_format: Ipv4Format::Mask,
    supports_ipv6: false,
    supports_mtu: true,
};

const RUCKUS_FASTIRON_SYNTAX: HierarchicalSyntax = HierarchicalSyntax {
    platform: Platform::RuckusFastiron,
    hostname_kw: "hostname",
    hostname_quote: QuoteStyle::Plain,
    desc_kw: "port-name",
    desc_quote: QuoteStyle::Plain,
    disable_kw: "disable",
    enable_kw: "enable",
    ipv4_format: Ipv4Format::Mask,
    supports_ipv6: false,
    supports_mtu: false,
};

const GENERIC_SYNTAX: HierarchicalSyntax = HierarchicalSyntax {
    platform: Platform::Generic,
    hostname_kw: "hostname",
    hostname_quote: QuoteStyle::Plain,
    desc_kw: "description",
    desc_quote: QuoteStyle::Plain,
    disable_kw: "shutdown",
    enable_kw: "no shutdown",
    ipv4_format: Ipv4Format::Cidr,
    supports_ipv6: true,
    supports_mtu: true,
};

macro_rules! impl_hierarchical_baseline_codec {
    ($ty:ty, $syntax:expr) => {
        impl PlatformCodec for $ty {
            fn platform(&self) -> Platform {
                $syntax.platform
            }

            fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
                canonicalize_hierarchical(tree, &$syntax)
            }

            fn lower(
                &self,
                canonical_tree: &Tree,
                consumed: &mut ConsumedNodes,
            ) -> Result<NeutralConfig, LowerError> {
                Ok(lower_hierarchical(canonical_tree, consumed, &$syntax))
            }

            fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
                emit_hierarchical(model, &$syntax)
            }
        }
    };
}

impl_hierarchical_baseline_codec!(ArubaAoscxCodec, ARUBA_AOSCX_SYNTAX);
impl_hierarchical_baseline_codec!(HpProcurveCodec, HP_PROCURVE_SYNTAX);
impl_hierarchical_baseline_codec!(HpComware5Codec, HP_COMWARE5_SYNTAX);
impl_hierarchical_baseline_codec!(HuaweiVrpCodec, HUAWEI_VRP_SYNTAX);
impl_hierarchical_baseline_codec!(RuckusFastironCodec, RUCKUS_FASTIRON_SYNTAX);
impl_hierarchical_baseline_codec!(GenericCodec, GENERIC_SYNTAX);

fn strip_quotes(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(trimmed)
}

fn format_maybe_quoted(value: &str, style: QuoteStyle) -> String {
    match style {
        QuoteStyle::Quoted => format!("\"{value}\""),
        QuoteStyle::Plain => value.to_string(),
    }
}

fn format_ipv4_cmd(prefix: Ipv4Prefix, fmt: Ipv4Format) -> String {
    match fmt {
        Ipv4Format::Cidr => format!("ip address {prefix}"),
        Ipv4Format::Mask => format!("ip address {} {}", prefix.addr(), prefix.mask()),
    }
}

fn parse_ipv4_cmd(text: &str) -> Option<Ipv4Prefix> {
    let rest = text.strip_prefix("ip address ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] => cidr.parse::<Ipv4Prefix>().ok(),
        [ip_s, mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            let len = mask_to_prefix_len(mask)?;
            Ipv4Prefix::new(ip, len).ok()
        }
        _ => None,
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

fn copy_children_verbatim(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let new_id = dest.add_child(dst_parent, &node.text, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn canonicalize_hierarchical(tree: &Tree, syntax: &HierarchicalSyntax) -> Result<Tree, LowerError> {
    let mut out = Tree::new(tree.driver.clone());
    let host_prefix = format!("{} ", syntax.hostname_kw);

    for child_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text.is_empty() {
            continue;
        }
        if let Some(rest) = text.strip_prefix(&host_prefix) {
            let host = strip_quotes(rest);
            if !host.is_empty() {
                let line = format!(
                    "{} {}",
                    syntax.hostname_kw,
                    format_maybe_quoted(host, syntax.hostname_quote)
                );
                out.add_child(out.root, &line, false, false)?;
                continue;
            }
        }
        if let Some(rest) = text.strip_prefix("interface ") {
            let iface_name = rest.trim();
            let header = format!("interface {iface_name}");
            let new_parent = out.add_child(out.root, &header, false, false)?;
            canonicalize_hierarchical_iface(tree, child_id, &mut out, new_parent, syntax)?;
            continue;
        }
        let new_parent = out.add_child(out.root, text, false, false)?;
        copy_children_verbatim(tree, child_id, &mut out, new_parent)?;
    }

    Ok(out)
}

fn canonicalize_hierarchical_iface(
    source: &Tree,
    src_parent: NodeId,
    dest: &mut Tree,
    dst_parent: NodeId,
    syntax: &HierarchicalSyntax,
) -> Result<(), LowerError> {
    let desc_prefix = format!("{} ", syntax.desc_kw);
    for child_id in source.arena[src_parent].children.iter() {
        let Some(node) = source.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if text == syntax.enable_kw {
            continue;
        }
        let canonical = if let Some(rest) = text.strip_prefix(&desc_prefix) {
            format!(
                "{} {}",
                syntax.desc_kw,
                format_maybe_quoted(strip_quotes(rest), syntax.desc_quote)
            )
        } else if let Some(prefix) = parse_ipv4_cmd(text) {
            format_ipv4_cmd(prefix, syntax.ipv4_format)
        } else if syntax.supports_ipv6
            && let Some(rest) = text.strip_prefix("ipv6 address ")
            && let Ok(prefix) = rest.trim().parse::<Ipv6Prefix>()
        {
            format!("ipv6 address {prefix}")
        } else {
            text.to_string()
        };
        let new_id = dest.add_child(dst_parent, &canonical, false, false)?;
        if node.is_branch() {
            copy_children_verbatim(source, child_id, dest, new_id)?;
        }
    }
    Ok(())
}

fn lower_hierarchical(
    canonical_tree: &Tree,
    consumed: &mut ConsumedNodes,
    syntax: &HierarchicalSyntax,
) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    let host_prefix = format!("{} ", syntax.hostname_kw);
    let desc_prefix = format!("{} ", syntax.desc_kw);

    for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
        let Some(node) = canonical_tree.get(child_id) else {
            continue;
        };
        let text = node.text.trim();
        if let Some(host_rest) = text.strip_prefix(&host_prefix)
            && node.is_leaf()
        {
            let host = strip_quotes(host_rest);
            if !host.is_empty() {
                model.hostname = Some(host.to_string());
                consumed.mark(child_id);
            }
        } else if let Some(iface_rest) = text.strip_prefix("interface ") {
            let name = iface_rest.trim().to_string();
            if name.is_empty() {
                continue;
            }
            let iface = ensure_iface(&mut model, &name);
            let children: Vec<NodeId> = canonical_tree.arena[child_id].children.iter().collect();
            if children.is_empty() {
                consumed.mark(child_id);
                continue;
            }
            for leaf_id in children {
                let Some(leaf) = canonical_tree.get(leaf_id) else {
                    continue;
                };
                if !leaf.is_leaf() {
                    continue;
                }
                let ltext = leaf.text.trim();
                if let Some(desc_rest) = ltext.strip_prefix(&desc_prefix) {
                    iface.description = Some(strip_quotes(desc_rest).to_string());
                    consumed.mark(leaf_id);
                } else if ltext == syntax.disable_kw {
                    iface.enabled = false;
                    consumed.mark(leaf_id);
                } else if ltext == syntax.enable_kw {
                    iface.enabled = true;
                    consumed.mark(leaf_id);
                } else if let Some(prefix) = parse_ipv4_cmd(ltext) {
                    iface.ipv4_addresses.push(prefix);
                    consumed.mark(leaf_id);
                } else if syntax.supports_ipv6
                    && let Some(v6_rest) = ltext.strip_prefix("ipv6 address ")
                    && let Ok(prefix) = v6_rest.trim().parse::<Ipv6Prefix>()
                {
                    iface.ipv6_addresses.push(prefix);
                    consumed.mark(leaf_id);
                } else if syntax.supports_mtu
                    && let Some(mtu_rest) = ltext.strip_prefix("mtu ")
                    && let Ok(mtu) = mtu_rest.trim().parse::<u32>()
                {
                    iface.mtu = Some(mtu);
                    consumed.mark(leaf_id);
                }
            }
        }
    }

    model
}

fn emit_hierarchical(
    model: &NeutralConfig,
    syntax: &HierarchicalSyntax,
) -> Result<Tree, RenderError> {
    let mut tree = Tree::for_platform(syntax.platform);
    if let Some(hostname) = &model.hostname {
        let line = format!(
            "{} {}",
            syntax.hostname_kw,
            format_maybe_quoted(hostname, syntax.hostname_quote)
        );
        tree.add_child(tree.root, &line, false, false)?;
    }

    for iface in model.interfaces.values() {
        let node = tree.add_child(
            tree.root,
            &format!("interface {}", iface.name),
            false,
            false,
        )?;
        if let Some(desc) = &iface.description {
            let line = format!(
                "{} {}",
                syntax.desc_kw,
                format_maybe_quoted(desc, syntax.desc_quote)
            );
            tree.add_child(node, &line, false, false)?;
        }
        if syntax.supports_mtu
            && let Some(mtu) = iface.mtu
        {
            tree.add_child(node, &format!("mtu {mtu}"), false, false)?;
        }
        for addr in &iface.ipv4_addresses {
            tree.add_child(
                node,
                &format_ipv4_cmd(*addr, syntax.ipv4_format),
                false,
                false,
            )?;
        }
        if syntax.supports_ipv6 {
            for addr in &iface.ipv6_addresses {
                tree.add_child(node, &format!("ipv6 address {addr}"), false, false)?;
            }
        }
        if !iface.enabled {
            tree.add_child(node, syntax.disable_kw, false, false)?;
        }
    }

    Ok(tree)
}
