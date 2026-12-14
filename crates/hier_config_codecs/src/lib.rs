//! Built-in bidirectional vendor configuration codecs for `hier_config`.
//!
//! Translates between vendor-specific [`hier_config_core::Tree`] instances and
//! the vendor-neutral [`hier_config_ir::NeutralDeviceConfig`] schema across all
//! 14 supported [`hier_config_core::Platform`] variants.

#![forbid(unsafe_code)]

pub mod checkpoint_codecs;
pub mod cisco_asa_codecs;
pub mod eigrp_rip_codecs;
pub mod evpn_topo_codecs;
pub mod f5_tmsh_codecs;
pub mod firewall_codecs;
pub mod frr_cumulus_codecs;
pub mod ipv6_routing_codecs;
pub mod lb_codecs;
pub mod linux_codecs;
pub mod nac_codecs;
pub mod ospf_vrf_codecs;
pub mod palo_alto_codecs;
pub mod platforms;
pub mod policy_fwd;
pub mod preprocess;
pub mod sros_and_legacy_codecs;
pub mod stp_codecs;

use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    LowerError, LoweringOptions, NeutralConfig, NeutralDeviceConfig, PlatformCodec, RenderError,
    RenderMode, RenderOutput, lower_tree_model_only_ref_with_codec,
    lower_tree_model_only_ref_with_codec_opts, lower_tree_model_only_with_codec,
    lower_tree_with_codec, lower_tree_with_codec_opts, render_tree_with_codec,
};

pub use checkpoint_codecs::parse_checkpoint_config;
pub use cisco_asa_codecs::parse_cisco_asa_config;
pub use f5_tmsh_codecs::parse_f5_tmsh_config;
pub use frr_cumulus_codecs::parse_frr_cumulus_sonic_config;
pub use lb_codecs::{
    LbVendor, emit_a10_slb, emit_f5_bigip_lb, emit_haproxy_lb, emit_lb_config, parse_a10_slb,
    parse_f5_bigip_lb, parse_haproxy_lb, parse_lb_config,
};
pub use linux_codecs::{
    LinuxParseError, emit_linux_network_config, format_tc_rate, parse_dscp_value,
    parse_linux_network_config, parse_linux_network_config_into, parse_tc_rate_bps,
};
pub use palo_alto_codecs::{emit_palo_alto_set, parse_palo_alto_config};
pub use platforms::{
    ARISTA_EOS_CODEC, ARUBA_AOSCX_CODEC, AristaEosCodec, ArubaAoscxCodec, CISCO_IOS_CODEC,
    CISCO_NXOS_CODEC, CISCO_XR_CODEC, CiscoIosCodec, CiscoNxosCodec, CiscoXrCodec,
    FORTINET_FORTIOS_CODEC, FortinetFortiosCodec, GENERIC_CODEC, GenericCodec, HP_COMWARE5_CODEC,
    HP_PROCURVE_CODEC, HUAWEI_VRP_CODEC, HpComware5Codec, HpProcurveCodec, HuaweiVrpCodec,
    JUNIPER_JUNOS_CODEC, JuniperJunosCodec, NOKIA_SRL_CODEC, NokiaSrlCodec, RUCKUS_FASTIRON_CODEC,
    RuckusFastironCodec, VYOS_CODEC, VyosCodec, expand_procurve_port_list,
};
pub use preprocess::{detect_platform_override, preprocess_config_text};
pub use sros_and_legacy_codecs::{
    parse_fastpath_config, parse_mrv_config, parse_nokia_sros_config,
};

/// Looks up the built-in [`PlatformCodec`] for `platform`.
///
/// Exhaustively registered for all 14 [`Platform`] variants.
pub const fn codec_for_platform(platform: Platform) -> Option<&'static dyn PlatformCodec> {
    match platform {
        Platform::AristaEos => Some(&ARISTA_EOS_CODEC),
        Platform::ArubaAoscx => Some(&ARUBA_AOSCX_CODEC),
        Platform::CiscoIos => Some(&CISCO_IOS_CODEC),
        Platform::CiscoNxos => Some(&CISCO_NXOS_CODEC),
        Platform::CiscoXr => Some(&CISCO_XR_CODEC),
        Platform::FortinetFortios => Some(&FORTINET_FORTIOS_CODEC),
        Platform::Generic => Some(&GENERIC_CODEC),
        Platform::HpComware5 => Some(&HP_COMWARE5_CODEC),
        Platform::HpProcurve => Some(&HP_PROCURVE_CODEC),
        Platform::HuaweiVrp => Some(&HUAWEI_VRP_CODEC),
        Platform::JuniperJunos => Some(&JUNIPER_JUNOS_CODEC),
        Platform::NokiaSrl => Some(&NOKIA_SRL_CODEC),
        Platform::RuckusFastiron => Some(&RUCKUS_FASTIRON_CODEC),
        Platform::Vyos => Some(&VYOS_CODEC),
    }
}

/// Lowers `tree` into a [`NeutralDeviceConfig`] using the built-in codec for
/// `tree.driver.platform`.
///
/// # Errors
///
/// Returns [`LowerError::UnsupportedPlatform`] if no codec is registered for
/// `tree.driver.platform`, or propagates errors from [`lower_tree_with_codec`].
pub fn lower_tree(tree: &Tree) -> Result<NeutralDeviceConfig, LowerError> {
    let codec = codec_for_platform(tree.driver.platform)
        .ok_or(LowerError::UnsupportedPlatform(tree.driver.platform))?;
    lower_tree_with_codec(tree, codec)
}

/// Lowers `tree` into a [`NeutralDeviceConfig`] using the built-in codec for
/// `tree.driver.platform` and explicit [`LoweringOptions`].
///
/// # Errors
///
/// Returns [`LowerError::UnsupportedPlatform`] if no codec is registered for
/// `tree.driver.platform`, or propagates errors from [`lower_tree_with_codec_opts`].
pub fn lower_tree_with_opts(
    tree: &Tree,
    opts: LoweringOptions,
) -> Result<NeutralDeviceConfig, LowerError> {
    let codec = codec_for_platform(tree.driver.platform)
        .ok_or(LowerError::UnsupportedPlatform(tree.driver.platform))?;
    lower_tree_with_codec_opts(tree, codec, opts)
}

/// Lowers a borrowed `tree` into a [`NeutralConfig`] model without building a
/// [`hier_config_ir::ResidualConfig`] tree, using the built-in codec for
/// `tree.driver.platform`.
///
/// Avoids unnecessary [`Tree`] cloning via
/// [`PlatformCodec::canonicalize_tree_cow`].
///
/// # Errors
///
/// Returns [`LowerError::UnsupportedPlatform`] if no codec is registered for
/// `tree.driver.platform`, or propagates errors from
/// [`lower_tree_model_only_ref_with_codec`].
pub fn lower_tree_model_only_ref(tree: &Tree) -> Result<NeutralConfig, LowerError> {
    let codec = codec_for_platform(tree.driver.platform)
        .ok_or(LowerError::UnsupportedPlatform(tree.driver.platform))?;
    lower_tree_model_only_ref_with_codec(tree, codec)
}

/// Lowers a borrowed `tree` into a [`NeutralConfig`] model using explicit
/// [`LoweringOptions`] without building a [`hier_config_ir::ResidualConfig`]
/// tree, using the built-in codec for `tree.driver.platform`.
///
/// # Errors
///
/// Returns [`LowerError::UnsupportedPlatform`] if no codec is registered for
/// `tree.driver.platform`, or propagates errors from
/// [`lower_tree_model_only_ref_with_codec_opts`].
pub fn lower_tree_model_only_ref_with_opts(
    tree: &Tree,
    opts: LoweringOptions,
) -> Result<NeutralConfig, LowerError> {
    let codec = codec_for_platform(tree.driver.platform)
        .ok_or(LowerError::UnsupportedPlatform(tree.driver.platform))?;
    lower_tree_model_only_ref_with_codec_opts(tree, codec, opts)
}

/// Lowers an owned `tree` into a [`NeutralConfig`] model without building a
/// [`hier_config_ir::ResidualConfig`] tree, using the built-in codec for `tree.driver.platform`.
///
/// # Errors
///
/// Returns [`LowerError::UnsupportedPlatform`] if no codec is registered for
/// `tree.driver.platform`, or propagates errors from [`lower_tree_model_only_with_codec`].
pub fn lower_tree_model_only(tree: Tree) -> Result<NeutralConfig, LowerError> {
    let codec = codec_for_platform(tree.driver.platform)
        .ok_or(LowerError::UnsupportedPlatform(tree.driver.platform))?;
    lower_tree_model_only_with_codec(tree, codec)
}

/// Renders `config` to `target` using the built-in codec for `target`.
///
/// # Errors
///
/// Returns [`RenderError::UnsupportedPlatform`] if no codec is registered for
/// `target`, or propagates errors from [`render_tree_with_codec`].
pub fn render_tree(
    config: &NeutralDeviceConfig,
    target: Platform,
    mode: RenderMode,
) -> Result<RenderOutput, RenderError> {
    let codec = codec_for_platform(target).ok_or(RenderError::UnsupportedPlatform(target))?;
    render_tree_with_codec(config, codec, mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_tree_model_only_ref_matches_owned_and_full() {
        let ios = "\
hostname edge-1
interface GigabitEthernet0/1
  ip address 10.0.0.1 255.255.255.0
ip route 0.0.0.0 0.0.0.0 10.0.0.254
";
        let tree = Tree::from_str(Platform::CiscoIos, ios).expect("parse ios");
        let full = lower_tree(&tree).expect("full").model;
        let by_ref = lower_tree_model_only_ref(&tree).expect("ref");
        let by_owned = lower_tree_model_only(tree).expect("owned");
        assert_eq!(by_ref, full);
        assert_eq!(by_owned, full);
    }
}
