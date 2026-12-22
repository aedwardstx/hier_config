//! Built-in platform-specific bidirectional [`hier_config_ir::PlatformCodec`] implementations.
//!
//! Re-exports all 14 built-in platform codec modules from the vendor-family crates
//! (`hier_config_codecs_ios`, `hier_config_codecs_junos`, `hier_config_codecs_firewalls`,
//! `hier_config_codecs_campus`).

pub use hier_config_codecs_campus::{
    ARUBA_AOSCX_CODEC, ArubaAoscxCodec, HP_COMWARE5_CODEC, HP_PROCURVE_CODEC, HUAWEI_VRP_CODEC,
    HpComware5Codec, HpProcurveCodec, HuaweiVrpCodec, aruba_aoscx, expand_procurve_port_list,
    hp_comware5, hp_procurve, huawei_vrp,
};
pub use hier_config_codecs_firewalls::{
    FORTINET_FORTIOS_CODEC, FortinetFortiosCodec, fortinet_fortios,
};
pub use hier_config_codecs_ios::{
    ARISTA_EOS_CODEC, AristaEosCodec, CISCO_IOS_CODEC, CISCO_NXOS_CODEC, CISCO_XR_CODEC,
    CiscoIosCodec, CiscoNxosCodec, CiscoXrCodec, arista_eos, cisco_ios, cisco_nxos, cisco_xr,
};
pub use hier_config_codecs_junos::{
    GENERIC_CODEC, GenericCodec, JUNIPER_JUNOS_CODEC, JuniperJunosCodec, NOKIA_SRL_CODEC,
    NokiaSrlCodec, RUCKUS_FASTIRON_CODEC, RuckusFastironCodec, VYOS_CODEC, VyosCodec, baseline,
    juniper_junos, vyos,
};
