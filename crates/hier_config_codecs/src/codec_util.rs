//! Shared internal tree-emission, tree-traversal, and parsing utilities used
//! across the built-in codec modules.

use std::fmt::Display;
use std::net::Ipv4Addr;

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, RenderError};
use hier_config_ir::primitives::{Ipv4Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{DEFAULT_VRF, NeutralConfig, NeutralInterface, NeutralVrf};
use hier_config_ir::{PlatformExtensionData, VendorExtension};

/// Thin ergonomic emitter wrapping `&mut Tree` for deduplicated line/stanza
/// emission across codecs.
pub(crate) struct TreeEm<'a>(pub(crate) &'a mut Tree);

impl TreeEm<'_> {
    pub(crate) fn r(&mut self, text: &str) -> Result<NodeId, RenderError> {
        let root = self.0.root;
        self.c(root, text)
    }

    pub(crate) fn r_new(&mut self, text: &str) -> Result<NodeId, RenderError> {
        let root = self.0.root;
        self.c_new(root, text)
    }

    pub(crate) fn c(&mut self, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
        if let Some(existing) = self.0.get_child_by_text(parent, text) {
            Ok(existing)
        } else {
            Ok(self.0.add_child(parent, text, false, false)?)
        }
    }

    pub(crate) fn c_new(&mut self, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
        Ok(self.0.add_child(parent, text, false, false)?)
    }

    pub(crate) fn r_if(&mut self, cond: bool, text: &str) -> Result<(), RenderError> {
        if cond {
            self.r(text)?;
        }
        Ok(())
    }

    pub(crate) fn c_if(
        &mut self,
        parent: NodeId,
        cond: bool,
        text: &str,
    ) -> Result<(), RenderError> {
        if cond {
            self.c(parent, text)?;
        }
        Ok(())
    }

    pub(crate) fn c_opt<T: Display>(
        &mut self,
        parent: NodeId,
        prefix: &str,
        val: Option<T>,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            self.c(parent, &format!("{prefix}{v}"))?;
        }
        Ok(())
    }

    pub(crate) fn r_opt<T: Display>(
        &mut self,
        prefix: &str,
        val: Option<T>,
    ) -> Result<(), RenderError> {
        let root = self.0.root;
        self.c_opt(root, prefix, val)
    }

    pub(crate) fn r_kv<T: Display>(
        &mut self,
        key: &str,
        val: Option<T>,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            self.r(&format!("{key} {v}"))?;
        }
        Ok(())
    }

    pub(crate) fn c_kv<T: Display>(
        &mut self,
        parent: NodeId,
        key: &str,
        val: Option<T>,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            self.c(parent, &format!("{key} {v}"))?;
        }
        Ok(())
    }

    pub(crate) fn vrf_node(
        &mut self,
        parent: NodeId,
        vrf_name: &str,
    ) -> Result<NodeId, RenderError> {
        if vrf_name == DEFAULT_VRF {
            Ok(parent)
        } else {
            self.c(parent, &format!("vrf {vrf_name}"))
        }
    }
}

/// Walks every non-empty tokenized child of `parent`.
pub(crate) fn walk_children_tokens(
    tree: &Tree,
    parent: NodeId,
    mut f: impl FnMut(NodeId, &[&str]),
) {
    for cid in tree.arena[parent].children.iter() {
        if let Some(node) = tree.get(cid) {
            let toks: Vec<&str> = node.text.split_whitespace().collect();
            if !toks.is_empty() {
                f(cid, &toks);
            }
        }
    }
}

/// Walks every child of `parent`, tokenizes its text, and calls `f`.
/// When `f` returns `true`, marks the child consumed; otherwise records
/// `all_ok = false`. Returns `all_ok`.
pub(crate) fn walk_children_tokens_ok(
    tree: &Tree,
    parent: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(NodeId, &[&str], &mut ConsumedNodes) -> bool,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[parent].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        if f(cid, &toks, consumed) {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    all_ok
}

/// Same as [`walk_children_tokens_ok`], and also marks `parent` consumed when
/// every child was handled.
pub(crate) fn walk_children_tokens_all_ok(
    tree: &Tree,
    parent: NodeId,
    consumed: &mut ConsumedNodes,
    f: impl FnMut(NodeId, &[&str], &mut ConsumedNodes) -> bool,
) -> bool {
    let all_ok = walk_children_tokens_ok(tree, parent, consumed, f);
    if all_ok {
        consumed.mark(parent);
    }
    all_ok
}

/// Recursively copies children from `src_parent` in `src` under `dst_parent` in `dst`.
pub(crate) fn copy_children_verbatim(
    src: &Tree,
    src_parent: NodeId,
    dst: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in src.arena[src_parent].children.iter() {
        let Some(child) = src.get(child_id) else {
            continue;
        };
        let new_id = dst.add_child(dst_parent, child.text.trim(), false, false)?;
        if !child.children.is_empty() {
            copy_children_verbatim(src, child_id, dst, new_id)?;
        }
    }
    Ok(())
}

/// Ensures an interface entry exists in `model.interfaces` and returns a mutable reference.
pub(crate) fn ensure_interface<'a>(
    model: &'a mut NeutralConfig,
    name: &str,
) -> &'a mut NeutralInterface {
    model
        .interfaces
        .entry(name.to_string())
        .or_insert_with(|| NeutralInterface::new(name))
}

/// Ensures a VRF entry exists in `model.vrfs` and returns a mutable reference.
pub(crate) fn ensure_vrf<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut NeutralVrf {
    model
        .vrfs
        .entry(name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: name.to_string(),
            ..NeutralVrf::default()
        })
}

/// Ensures a [`VendorExtension`] exists for `platform` and returns its mutable data.
pub(crate) fn vendor_ext_data(
    vendor_ext: &mut Option<Box<VendorExtension>>,
    platform: Platform,
) -> &mut PlatformExtensionData {
    vendor_ext
        .get_or_insert_with(|| Box::new(VendorExtension::for_platform(platform)))
        .data_mut()
}

/// Formats a [`PortRange`] as `"N"` when single-port or `"start-end"` otherwise.
pub(crate) fn format_port_range(range: PortRange) -> String {
    if range.start() == range.end() {
        range.start().to_string()
    } else {
        format!("{}-{}", range.start(), range.end())
    }
}

/// Converts a contiguous IPv4 subnet mask to its CIDR prefix length (`0..=32`).
pub(crate) fn mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    if bits.trailing_zeros() + ones == 32 {
        u8::try_from(ones).ok()
    } else {
        None
    }
}

/// Parses an `<ipv4> <mask>` pair or `<ipv4>/<len>` CIDR into [`Ipv4Prefix`].
pub(crate) fn parse_ipv4_cmd(tokens: &[&str]) -> Option<Ipv4Prefix> {
    match tokens {
        [cidr] if cidr.contains('/') => cidr.parse::<Ipv4Prefix>().ok(),
        [addr, mask] => {
            let ip: Ipv4Addr = addr.parse().ok()?;
            let m: Ipv4Addr = mask.parse().ok()?;
            let len = mask_to_prefix_len(m)?;
            Ipv4Prefix::new(ip, len).ok()
        }
        _ => None,
    }
}

/// Strips one layer of matching outer `"` or `'` quotes if present.
pub(crate) fn strip_quotes(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

/// Pushes `item` into `vec` only if not already present.
pub(crate) fn push_unique<T: PartialEq>(vec: &mut Vec<T>, item: T) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}
