//! Shared vendor codec primitives and multi-vendor domain helpers for `hier_config_codecs`.

#![forbid(unsafe_code)]

pub mod aaa_snmp_codecs;
pub mod canonicalize;
pub mod cli_helpers;
pub mod codec_util;
pub mod eigrp_rip_codecs;
pub mod evpn_topo_codecs;
pub mod firewall_codecs;
pub mod ipv6_routing_codecs;
pub mod management_codecs;
pub mod mpls_codecs;
pub mod multicast_codecs;
pub mod nac_codecs;
pub mod ospf_vrf_codecs;
pub mod policy_fwd;
pub mod preprocess;
pub mod qos_codecs;
pub mod srv6_codecs;
pub mod stp_codecs;
pub mod vendor_ext_codecs;

use hier_config_core::{Platform, Tree};
use hier_config_ir::{NeutralConfig, RenderError};

/// Emits Ring 1b (`ManagementConfig`) and Ring 2 (`VendorExtension`) stanzas
/// from `model` into `tree` for `platform`.
///
/// # Errors
/// Propagates tree insertion errors as [`RenderError`].
pub fn emit_platform_management_and_ext(
    platform: Platform,
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    management_codecs::emit_platform_management(platform, model, tree)?;
    multicast_codecs::emit_platform_multicast(platform, model, tree)?;
    vendor_ext_codecs::emit_platform_vendor_ext(platform, vendor_ext, tree)?;
    Ok(())
}

/// Wires Ring 1b (`ManagementConfig`) and Ring 2 (`VendorExtension`) lowering
/// hooks into a [`hier_config_ir::PlatformCodec`] implementation.
#[macro_export]
macro_rules! impl_management_and_vendor_ext_hooks {
    () => {
        fn lower_management_and_extensions(
            &self,
            canonical_tree: &hier_config_core::Tree,
            model: &mut hier_config_ir::NeutralConfig,
            vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
            consumed: &mut hier_config_ir::ConsumedNodes,
        ) -> Result<(), hier_config_ir::LowerError> {
            let platform = self.platform();
            $crate::management_codecs::lower_platform_management(
                platform,
                canonical_tree,
                model,
                consumed,
            );
            $crate::multicast_codecs::lower_platform_multicast(
                platform,
                canonical_tree,
                model,
                consumed,
            );
            $crate::vendor_ext_codecs::lower_platform_vendor_ext(
                platform,
                canonical_tree,
                vendor_ext,
                consumed,
            );
            Ok(())
        }
    };
}
