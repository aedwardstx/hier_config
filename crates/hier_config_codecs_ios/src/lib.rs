//! IOS-family vendor codecs (Cisco IOS/NX-OS/IOS-XR, Arista EOS) and load-balancer codecs.

#![forbid(unsafe_code)]

pub(crate) use hier_config_codec_common::{
    canonicalize, codec_util, eigrp_rip_codecs, emit_platform_management_and_ext, evpn_topo_codecs,
    firewall_codecs, impl_management_and_vendor_ext_hooks, ipv6_routing_codecs, mpls_codecs,
    nac_codecs, ospf_vrf_codecs, policy_fwd, qos_codecs, srv6_codecs, stp_codecs,
};

pub mod arista_eos;
pub mod cisco_ios;
pub mod cisco_nxos;
pub mod cisco_xr;
pub mod f5_tmsh_codecs;
pub(crate) mod ios_family;
pub mod lb_codecs;

pub use arista_eos::{ARISTA_EOS_CODEC, AristaEosCodec};
pub use cisco_ios::{CISCO_IOS_CODEC, CiscoIosCodec};
pub use cisco_nxos::{CISCO_NXOS_CODEC, CiscoNxosCodec};
pub use cisco_xr::{CISCO_XR_CODEC, CiscoXrCodec};
pub use f5_tmsh_codecs::parse_f5_tmsh_config;
pub use lb_codecs::{
    LbVendor, emit_a10_slb, emit_f5_bigip_lb, emit_haproxy_lb, emit_lb_config, parse_a10_slb,
    parse_f5_bigip_lb, parse_haproxy_lb, parse_lb_config,
};
