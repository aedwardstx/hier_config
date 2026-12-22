//! Firewall vendor codecs (Fortinet `FortiOS`, Palo Alto PAN-OS / ION,
//! Check Point, Cisco ASA, and Panorama / `FortiManager` management flattener).

#![forbid(unsafe_code)]

pub(crate) use hier_config_codec_common::{
    canonicalize, codec_util, emit_platform_management_and_ext, firewall_codecs,
    impl_management_and_vendor_ext_hooks, mpls_codecs, ospf_vrf_codecs,
};

pub mod checkpoint_codecs;
pub mod cisco_asa_codecs;
pub mod firewall_manager;
pub mod fortinet_fortios;
pub mod palo_alto_codecs;
pub mod palo_alto_ion_codecs;

pub use checkpoint_codecs::parse_checkpoint_config;
pub use cisco_asa_codecs::parse_cisco_asa_config;
pub use firewall_manager::{
    FortiManagerAddress, FortiManagerAdom, FortiManagerDevice, FortiManagerPolicy,
    FortiManagerPolicyPackage, ManagerStaticRoute, PanoramaAddressGroup, PanoramaAddressObject,
    PanoramaDeviceGroup, PanoramaExport, PanoramaManagedDevice, PanoramaSecurityRule,
    PanoramaServiceObject, flatten_fortimanager_all, flatten_fortimanager_device,
    flatten_fortimanager_device_with_base, flatten_panorama_all, flatten_panorama_device,
    flatten_panorama_device_vsys, flatten_panorama_device_with_base, flatten_panorama_ha_xml_pair,
    parse_fortimanager_adom_json, parse_panorama_export_json, parse_panorama_export_xml,
};
pub use fortinet_fortios::{FORTINET_FORTIOS_CODEC, FortinetFortiosCodec};
pub use palo_alto_codecs::{emit_palo_alto_set, parse_palo_alto_config};
pub use palo_alto_ion_codecs::{
    PaloAltoIonSiteResult, parse_palo_alto_ion_config, parse_palo_alto_ion_site,
    parse_palo_alto_ion_yaml_value,
};
