//! Campus switch vendor codecs (Aruba AOS-CX, HP `ProCurve`/Comware5, Huawei VRP).

#![forbid(unsafe_code)]

pub(crate) use hier_config_codec_common::{
    canonicalize, cli_helpers, codec_util, emit_platform_management_and_ext,
    impl_management_and_vendor_ext_hooks, nac_codecs, stp_codecs,
};

pub mod aruba_aoscx;
pub mod hp_comware5;
pub mod hp_procurve;
pub mod huawei_vrp;
pub(crate) mod vrp_comware_common;

pub use aruba_aoscx::{ARUBA_AOSCX_CODEC, ArubaAoscxCodec};
pub use hp_comware5::{HP_COMWARE5_CODEC, HpComware5Codec};
pub use hp_procurve::{HP_PROCURVE_CODEC, HpProcurveCodec, expand_procurve_port_list};
pub use huawei_vrp::{HUAWEI_VRP_CODEC, HuaweiVrpCodec};
