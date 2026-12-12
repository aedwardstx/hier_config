//! Built-in platform-specific bidirectional [`hier_config_ir::PlatformCodec`] implementations.

pub mod arista_eos;
pub mod baseline;
pub mod cisco_ios;
pub mod cisco_nxos;
pub mod cisco_xr;
pub mod fortinet_fortios;
pub mod juniper_junos;
pub mod vyos;

pub use arista_eos::{ARISTA_EOS_CODEC, AristaEosCodec};
pub use baseline::{
    ARUBA_AOSCX_CODEC, ArubaAoscxCodec, GENERIC_CODEC, GenericCodec, HP_COMWARE5_CODEC,
    HP_PROCURVE_CODEC, HUAWEI_VRP_CODEC, HpComware5Codec, HpProcurveCodec, HuaweiVrpCodec,
    NOKIA_SRL_CODEC, NokiaSrlCodec, RUCKUS_FASTIRON_CODEC, RuckusFastironCodec,
};
pub use cisco_ios::{CISCO_IOS_CODEC, CiscoIosCodec};
pub use cisco_nxos::{CISCO_NXOS_CODEC, CiscoNxosCodec};
pub use cisco_xr::{CISCO_XR_CODEC, CiscoXrCodec};
pub use fortinet_fortios::{FORTINET_FORTIOS_CODEC, FortinetFortiosCodec};
pub use juniper_junos::{JUNIPER_JUNOS_CODEC, JuniperJunosCodec};
pub use vyos::{VYOS_CODEC, VyosCodec};
