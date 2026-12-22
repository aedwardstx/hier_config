//! Junos, `VyOS`, Linux, FRR/Cumulus/`SONiC`, `OpenConfig`, Nokia SR-OS/SRL, and baseline vendor codecs.

#![forbid(unsafe_code)]

pub(crate) use hier_config_codec_common::{
    aaa_snmp_codecs, canonicalize, codec_util, emit_platform_management_and_ext, evpn_topo_codecs,
    firewall_codecs, impl_management_and_vendor_ext_hooks, ipv6_routing_codecs, mpls_codecs,
    multicast_codecs, ospf_vrf_codecs, srv6_codecs, stp_codecs,
};

pub mod baseline;
pub mod frr_cumulus_codecs;
pub mod juniper_junos;
pub mod linux_codecs;
pub mod openconfig_codecs;
pub mod sros_and_legacy_codecs;
pub mod vyos;

pub use baseline::{
    GENERIC_CODEC, GenericCodec, NOKIA_SRL_CODEC, NokiaSrlCodec, RUCKUS_FASTIRON_CODEC,
    RuckusFastironCodec,
};
pub use frr_cumulus_codecs::parse_frr_cumulus_sonic_config;
pub use juniper_junos::{JUNIPER_JUNOS_CODEC, JuniperJunosCodec};
pub use linux_codecs::{
    LinuxParseError, emit_linux_network_config, emit_nftables_ruleset, format_tc_rate,
    parse_dscp_value, parse_linux_network_config, parse_linux_network_config_into,
    parse_tc_rate_bps,
};
pub use openconfig_codecs::{
    OpenConfigError, emit_openconfig_json, parse_openconfig_json, parse_openconfig_json_into,
};
pub use sros_and_legacy_codecs::{
    parse_fastpath_config, parse_mrv_config, parse_nokia_sros_config,
};
pub use vyos::{VYOS_CODEC, VyosCodec};
