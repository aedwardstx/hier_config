//! Baseline bidirectional [`PlatformCodec`] implementations for remaining platforms:
//!
//! - [`NokiaSrlCodec`] (`Platform::NokiaSrl`)
//! - [`RuckusFastironCodec`] (`Platform::RuckusFastiron`)
//! - [`GenericCodec`] (`Platform::Generic`)
//!
//! Each codec lowers and emits hostname plus core interface attributes while
//! preserving all vendor-specific commands losslessly in [`hier_config_ir::ResidualConfig`].

use crate::codec_util::{
    TreeEm, copy_children_verbatim, ensure_interface, parse_ipv4_cmd, strip_quotes,
};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::primitives::{Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{NeutralConfig, NeutralInterface};

// ---------------------------------------------------------------------------
// Public codec types and static instances
// ---------------------------------------------------------------------------

/// Baseline [`PlatformCodec`] for Nokia SR Linux (`Platform::NokiaSrl`).
#[derive(Debug, Clone, Copy, Default)]
pub struct NokiaSrlCodec;

/// Shared static [`NokiaSrlCodec`] instance.
pub static NOKIA_SRL_CODEC: NokiaSrlCodec = NokiaSrlCodec;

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

    crate::impl_management_and_vendor_ext_hooks!();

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
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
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

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::NokiaSrl);
        let mut em = TreeEm(&mut tree);
        em.r_kv(
            "set system name host-name",
            model.system.hostname.as_deref(),
        )?;
        for iface in model.interfaces.values() {
            let (base, sub) = split_srl_interface_name(&iface.name);
            let iface_prefix = match sub {
                Some(idx) => format!("set interface {base} subinterface {idx}"),
                None => format!("set interface {base}"),
            };
            em.r_kv(
                &format!("{iface_prefix} description"),
                iface.description.as_deref(),
            )?;
            em.r_if(
                !iface.is_enabled(),
                &format!("{iface_prefix} admin-state disable"),
            )?;
            let sub_prefix = format!("set interface {base} subinterface {}", sub.unwrap_or("0"));
            for addr in iface.ipv4_addresses() {
                em.r_new(&format!("{sub_prefix} ipv4 address {addr}"))?;
            }
            for addr in iface.ipv6_addresses() {
                em.r_new(&format!("{sub_prefix} ipv6 address {addr}"))?;
            }
        }
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;
        Ok(tree)
    }
}

fn split_srl_interface_name(name: &str) -> (&str, Option<&str>) {
    match name.split_once('.') {
        Some((base, idx)) if idx.chars().all(|c| c.is_ascii_digit()) => (base, Some(idx)),
        _ => (name, None),
    }
}

fn lower_nokia_srl_line(text: &str, model: &mut NeutralConfig) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let (iface_name, rest, is_sub) = match tokens.as_slice() {
        ["set", "system", "name", "host-name", host] => {
            model.system.hostname = Some((*host).to_string());
            return true;
        }
        ["set", "interface", iface, "subinterface", idx, rest @ ..] => {
            (format!("{iface}.{idx}"), rest, true)
        }
        ["set", "interface", iface, rest @ ..] => ((*iface).to_string(), rest, false),
        _ => return false,
    };
    match rest {
        ["admin-state", "disable"] => {
            ensure_interface(model, &iface_name).enabled = Some(false);
            true
        }
        ["description", ..] => text
            .split_once(" description ")
            .map(|(_, d)| d.trim())
            .is_some_and(|desc| {
                ensure_interface(model, &iface_name).set_description(desc);
                true
            }),
        ["ipv4", "address", cidr] if is_sub => cidr.parse::<Ipv4Prefix>().is_ok_and(|p| {
            ensure_interface(model, &iface_name)
                .l3_mut()
                .ipv4_addresses
                .push(p);
            true
        }),
        ["ipv6", "address", cidr] if is_sub => cidr.parse::<Ipv6Prefix>().is_ok_and(|p| {
            ensure_interface(model, &iface_name)
                .l3_mut()
                .ipv6_addresses
                .push(p);
            true
        }),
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
struct HierarchicalSyntax {
    platform: Platform,
    hostname_kw: &'static str,
    desc_kw: &'static str,
    disable_kw: &'static str,
    enable_kw: &'static str,
    ipv4_format: Ipv4Format,
    supports_ipv6: bool,
    supports_mtu: bool,
}

const RUCKUS_FASTIRON_SYNTAX: HierarchicalSyntax = HierarchicalSyntax {
    platform: Platform::RuckusFastiron,
    hostname_kw: "hostname",
    desc_kw: "port-name",
    disable_kw: "disable",
    enable_kw: "enable",
    ipv4_format: Ipv4Format::Mask,
    supports_ipv6: false,
    supports_mtu: false,
};

const GENERIC_SYNTAX: HierarchicalSyntax = HierarchicalSyntax {
    platform: Platform::Generic,
    hostname_kw: "hostname",
    desc_kw: "description",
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

            crate::impl_management_and_vendor_ext_hooks!();

            fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
                canonicalize_hierarchical(tree, &$syntax)
            }

            fn lower(
                &self,
                canonical_tree: &Tree,
                _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
                consumed: &mut ConsumedNodes,
            ) -> Result<NeutralConfig, LowerError> {
                Ok(lower_hierarchical(canonical_tree, consumed, &$syntax))
            }

            fn emit(
                &self,
                model: &NeutralConfig,
                vendor_ext: Option<&hier_config_ir::VendorExtension>,
            ) -> Result<Tree, RenderError> {
                let mut tree = emit_hierarchical(model, &$syntax)?;
                crate::emit_platform_management_and_ext(
                    self.platform(),
                    model,
                    vendor_ext,
                    &mut tree,
                )?;
                Ok(tree)
            }
        }
    };
}

impl_hierarchical_baseline_codec!(RuckusFastironCodec, RUCKUS_FASTIRON_SYNTAX);
impl_hierarchical_baseline_codec!(GenericCodec, GENERIC_SYNTAX);

fn format_ipv4_cmd(prefix: Ipv4Prefix, fmt: Ipv4Format) -> String {
    match fmt {
        Ipv4Format::Cidr => format!("ip address {prefix}"),
        Ipv4Format::Mask => format!("ip address {} {}", prefix.addr(), prefix.mask()),
    }
}

fn parse_ip_address_line(text: &str) -> Option<Ipv4Prefix> {
    let tokens: Vec<&str> = text
        .strip_prefix("ip address ")?
        .split_whitespace()
        .collect();
    parse_ipv4_cmd(&tokens)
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
                out.add_child(
                    out.root,
                    &format!("{} {host}", syntax.hostname_kw),
                    false,
                    false,
                )?;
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
            format!("{} {}", syntax.desc_kw, strip_quotes(rest))
        } else if let Some(prefix) = parse_ip_address_line(text) {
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

fn lower_hierarchical_iface_leaf(
    ltext: &str,
    desc_prefix: &str,
    syntax: &HierarchicalSyntax,
    iface: &mut NeutralInterface,
) -> bool {
    if let Some(desc_rest) = ltext.strip_prefix(desc_prefix) {
        iface.set_description(strip_quotes(desc_rest).to_string());
    } else if ltext == syntax.disable_kw {
        iface.enabled = Some(false);
    } else if ltext == syntax.enable_kw {
        iface.enabled = None;
    } else if let Some(prefix) = parse_ip_address_line(ltext) {
        iface.l3_mut().ipv4_addresses.push(prefix);
    } else if syntax.supports_ipv6
        && let Some(v6_rest) = ltext.strip_prefix("ipv6 address ")
        && let Ok(prefix) = v6_rest.trim().parse::<Ipv6Prefix>()
    {
        iface.l3_mut().ipv6_addresses.push(prefix);
    } else if syntax.supports_mtu
        && let Some(mtu_rest) = ltext.strip_prefix("mtu ")
        && let Ok(mtu) = mtu_rest.trim().parse::<u32>()
    {
        iface.mtu = Some(mtu);
    } else {
        return false;
    }
    true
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
                model.system.hostname = Some(host.to_string());
                consumed.mark(child_id);
            }
        } else if let Some(iface_rest) = text.strip_prefix("interface ") {
            let name = iface_rest.trim().to_string();
            if name.is_empty() {
                continue;
            }
            let iface = ensure_interface(&mut model, &name);
            let children: Vec<NodeId> = canonical_tree.arena[child_id].children.iter().collect();
            if children.is_empty() {
                consumed.mark(child_id);
                continue;
            }
            for leaf_id in children {
                if let Some(leaf) = canonical_tree.get(leaf_id)
                    && leaf.is_leaf()
                    && lower_hierarchical_iface_leaf(leaf.text.trim(), &desc_prefix, syntax, iface)
                {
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
    let mut em = TreeEm(&mut tree);
    em.r_kv(syntax.hostname_kw, model.system.hostname.as_deref())?;

    for iface in model.interfaces.values() {
        let node = em.r_new(&format!("interface {}", iface.name))?;
        em.c_kv(node, syntax.desc_kw, iface.description.as_deref())?;
        if syntax.supports_mtu {
            em.c_kv(node, "mtu", iface.mtu)?;
        }
        for addr in iface.ipv4_addresses() {
            em.c_new(node, &format_ipv4_cmd(*addr, syntax.ipv4_format))?;
        }
        if syntax.supports_ipv6 {
            for addr in iface.ipv6_addresses() {
                em.c_new(node, &format!("ipv6 address {addr}"))?;
            }
        }
        em.c_if(node, !iface.is_enabled(), syntax.disable_kw)?;
    }

    Ok(tree)
}
