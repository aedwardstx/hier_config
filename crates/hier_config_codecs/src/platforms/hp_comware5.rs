//! Bidirectional vendor-neutral codec for HP / H3C Comware 5 & 7 (`Platform::HpComware5`).
//!
//! Covers `sysname`, VLANs (`vlan <id>`, `vlan <start> to <end>`), VRFs
//! (`ip vpn-instance`), interfaces (L2 access/trunk/hybrid, `Bridge-Aggregation`
//! LAGs, IPv4/IPv6 addressing, MTU, VRF binding, interface STP, `packet-filter`
//! ACL bindings for Comware v5 and v7), global STP, static routes
//! (`ip route-static`), OSPF (`ospf`), BGP (`bgp`), and IPv4 ACLs
//! (`acl number <id>` / `acl basic|advanced <id|name>`).

use crate::platforms::vrp_comware_common::{self, VrpDialect};
use hier_config_core::{Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::NeutralConfig;

/// Bidirectional [`PlatformCodec`] for HP / H3C Comware 5 & 7 (`Platform::HpComware5`).
#[derive(Debug, Clone, Copy, Default)]
pub struct HpComware5Codec;

/// Shared static [`HpComware5Codec`] instance registered for [`Platform::HpComware5`].
pub static HP_COMWARE5_CODEC: HpComware5Codec = HpComware5Codec;

impl PlatformCodec for HpComware5Codec {
    fn platform(&self) -> Platform {
        Platform::HpComware5
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        vrp_comware_common::canonicalize(tree, VrpDialect::Comware5)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        Ok(vrp_comware_common::lower(
            canonical_tree,
            VrpDialect::Comware5,
            consumed,
            None,
        ))
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        vrp_comware_common::emit(model, vendor_ext, VrpDialect::Comware5, None)
    }
}
