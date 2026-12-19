//! Built-in platform-specific bidirectional [`hier_config_ir::PlatformCodec`] implementations.

pub mod arista_eos;
pub mod aruba_aoscx;
pub mod baseline;
pub mod cisco_ios;
pub mod cisco_nxos;
pub mod cisco_xr;
pub mod fortinet_fortios;
pub mod hp_comware5;
pub mod hp_procurve;
pub mod huawei_vrp;
pub(crate) mod ios_family;
pub mod juniper_junos;
pub(crate) mod vrp_comware_common;
pub mod vyos;

pub use arista_eos::{ARISTA_EOS_CODEC, AristaEosCodec};
pub use aruba_aoscx::{ARUBA_AOSCX_CODEC, ArubaAoscxCodec};
pub use baseline::{
    GENERIC_CODEC, GenericCodec, NOKIA_SRL_CODEC, NokiaSrlCodec, RUCKUS_FASTIRON_CODEC,
    RuckusFastironCodec,
};
pub use cisco_ios::{CISCO_IOS_CODEC, CiscoIosCodec};
pub use cisco_nxos::{CISCO_NXOS_CODEC, CiscoNxosCodec};
pub use cisco_xr::{CISCO_XR_CODEC, CiscoXrCodec};
pub use fortinet_fortios::{FORTINET_FORTIOS_CODEC, FortinetFortiosCodec};
pub use hp_comware5::{HP_COMWARE5_CODEC, HpComware5Codec};
pub use hp_procurve::{HP_PROCURVE_CODEC, HpProcurveCodec, expand_procurve_port_list};
pub use huawei_vrp::{HUAWEI_VRP_CODEC, HuaweiVrpCodec};
pub use juniper_junos::{JUNIPER_JUNOS_CODEC, JuniperJunosCodec};
pub use vyos::{VYOS_CODEC, VyosCodec};
