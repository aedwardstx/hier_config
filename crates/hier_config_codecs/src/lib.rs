//! Built-in bidirectional vendor configuration codecs for `hier_config`.
//!
//! Translates between vendor-specific [`hier_config_core::Tree`] instances and
//! the vendor-neutral [`hier_config_ir::NeutralDeviceConfig`] schema across all
//! 14 supported [`hier_config_core::Platform`] variants.

#![forbid(unsafe_code)]

pub mod aaa_snmp_codecs;
pub mod checkpoint_codecs;
pub mod cisco_asa_codecs;
pub(crate) mod codec_util;
pub mod eigrp_rip_codecs;
pub mod evpn_topo_codecs;
pub mod f5_tmsh_codecs;
pub mod firewall_codecs;
pub mod firewall_manager;
pub mod frr_cumulus_codecs;
pub mod ipv6_routing_codecs;
pub mod lb_codecs;
pub mod linux_codecs;
pub mod management_codecs;
pub mod mpls_codecs;
pub mod multicast_codecs;
pub mod nac_codecs;
pub mod openconfig_codecs;
pub mod ospf_vrf_codecs;
pub mod palo_alto_codecs;
pub mod platform_detect;
pub mod platforms;
pub mod policy_fwd;
pub mod preprocess;
pub mod qos_codecs;
pub mod registry;
pub mod sros_and_legacy_codecs;
pub mod srv6_codecs;
pub mod stp_codecs;
pub mod translate;
pub mod vendor_ext_codecs;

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
/// hooks into a [`PlatformCodec`] implementation.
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
pub use firewall_manager::{
    FortiManagerAddress, FortiManagerAdom, FortiManagerDevice, FortiManagerPolicy,
    FortiManagerPolicyPackage, ManagerStaticRoute, PanoramaAddressGroup, PanoramaAddressObject,
    PanoramaDeviceGroup, PanoramaExport, PanoramaManagedDevice, PanoramaSecurityRule,
    PanoramaServiceObject, flatten_fortimanager_all, flatten_fortimanager_device,
    flatten_fortimanager_device_with_base, flatten_panorama_all, flatten_panorama_device,
    flatten_panorama_device_vsys, flatten_panorama_device_with_base, flatten_panorama_ha_xml_pair,
    parse_fortimanager_adom_json, parse_panorama_export_json, parse_panorama_export_xml,
};
pub use frr_cumulus_codecs::parse_frr_cumulus_sonic_config;
pub use lb_codecs::{
    LbVendor, emit_a10_slb, emit_f5_bigip_lb, emit_haproxy_lb, emit_lb_config, parse_a10_slb,
    parse_f5_bigip_lb, parse_haproxy_lb, parse_lb_config,
};
pub use linux_codecs::{
    LinuxParseError, emit_linux_network_config, emit_nftables_ruleset, format_tc_rate,
    parse_dscp_value, parse_linux_network_config, parse_linux_network_config_into,
    parse_tc_rate_bps,
};
pub use openconfig_codecs::{
    OpenConfigError, emit_openconfig_json, parse_openconfig_json, parse_openconfig_json_into,
};
pub use palo_alto_codecs::{emit_palo_alto_set, parse_palo_alto_config};
pub use platform_detect::{
    BEST_FIT_SHORTLIST, BestFitDetection, DetectionConfidence, HIGH_RESIDUAL_RATIO_THRESHOLD,
    PlatformDetection, detect_platform_best_fit, detect_platform_from_text,
    detect_platform_with_confidence,
};
pub use platforms::{
    ARISTA_EOS_CODEC, ARUBA_AOSCX_CODEC, AristaEosCodec, ArubaAoscxCodec, CISCO_IOS_CODEC,
    CISCO_NXOS_CODEC, CISCO_XR_CODEC, CiscoIosCodec, CiscoNxosCodec, CiscoXrCodec,
    FORTINET_FORTIOS_CODEC, FortinetFortiosCodec, GENERIC_CODEC, GenericCodec, HP_COMWARE5_CODEC,
    HP_PROCURVE_CODEC, HUAWEI_VRP_CODEC, HpComware5Codec, HpProcurveCodec, HuaweiVrpCodec,
    JUNIPER_JUNOS_CODEC, JuniperJunosCodec, NOKIA_SRL_CODEC, NokiaSrlCodec, RUCKUS_FASTIRON_CODEC,
    RuckusFastironCodec, VYOS_CODEC, VyosCodec, expand_procurve_port_list,
};
pub use preprocess::{detect_platform_override, preprocess_config_text};
pub use registry::{
    CodecCapabilities, CodecError, CodecRegistry, NeutralCodec, PlatformId, device_from_text,
    device_to_text, register_neutral_codec, registered_codec_ids, unregister_neutral_codec,
};
pub use sros_and_legacy_codecs::{
    parse_fastpath_config, parse_mrv_config, parse_nokia_sros_config,
};
pub use translate::{
    InterfaceNamingPolicy, MigrationSpec, TranslatedDevice, TranslationDispositionEntry,
    TranslationError, TranslationReport, translate_device,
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
pub fn lower_tree_model_only_ref(tree: &Tree) -> Result<NeutralDeviceConfig, LowerError> {
    let codec = codec_for_platform(tree.driver.platform)
        .ok_or(LowerError::UnsupportedPlatform(tree.driver.platform))?;
    lower_tree_model_only_ref_with_codec(tree, codec)
}

/// Lowers a borrowed `tree` into a [`NeutralDeviceConfig`] using explicit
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
) -> Result<NeutralDeviceConfig, LowerError> {
    let codec = codec_for_platform(tree.driver.platform)
        .ok_or(LowerError::UnsupportedPlatform(tree.driver.platform))?;
    lower_tree_model_only_ref_with_codec_opts(tree, codec, opts)
}

/// Lowers an owned `tree` into a [`NeutralDeviceConfig`] without building a
/// [`hier_config_ir::ResidualConfig`] tree, using the built-in codec for `tree.driver.platform`.
///
/// # Errors
///
/// Returns [`LowerError::UnsupportedPlatform`] if no codec is registered for
/// `tree.driver.platform`, or propagates errors from [`lower_tree_model_only_with_codec`].
pub fn lower_tree_model_only(tree: Tree) -> Result<NeutralDeviceConfig, LowerError> {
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

/// Redacts secret-bearing tokens from `line` using the registered codec for `platform`
/// (falling back to [`hier_config_ir::redact_secret_line`] when no codec is registered).
#[must_use]
pub fn redact_line_for_platform(platform: Platform, line: &str) -> String {
    codec_for_platform(platform).map_or_else(
        || hier_config_ir::redact_secret_line(line),
        |codec| codec.redact_secret_line(line),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aaa_snmp_roundtrip_and_platform_secret_redaction() {
        let ios = "\
hostname edge-1
aaa authentication login default group tacacs+ local
snmp-server community corp-ro RO 10
";
        let ios_tree = Tree::from_str(Platform::CiscoIos, ios).expect("parse ios");
        let lowered_ios = lower_tree(&ios_tree).expect("lower ios");
        let ios_mgmt = lowered_ios.neutral.effective_management();
        assert_eq!(ios_mgmt.aaa.login_lists.len(), 1);
        assert_eq!(ios_mgmt.aaa.login_lists[0].list_name, "default");
        assert_eq!(ios_mgmt.observability.snmp.communities.len(), 1);
        assert_eq!(ios_mgmt.observability.snmp.communities[0].access_mode, "ro");
        assert_eq!(
            ios_mgmt.observability.snmp.communities[0]
                .client_filter
                .as_deref(),
            Some("10")
        );
        let rendered_ios =
            render_tree(&lowered_ios, Platform::CiscoIos, RenderMode::Strict).expect("render ios");
        let re_ios = lower_tree(&rendered_ios.tree).expect("re-lower ios");
        let re_ios_mgmt = re_ios.neutral.effective_management();
        assert_eq!(re_ios_mgmt.aaa.login_lists, ios_mgmt.aaa.login_lists);
        assert_eq!(
            re_ios_mgmt.observability.snmp.communities,
            ios_mgmt.observability.snmp.communities
        );

        let junos = "\
set system host-name fw-1
set system authentication-order tacplus
set system authentication-order password
set snmp community corp-rw authorization read-write
set snmp community corp-rw clients 192.0.2.0/24
";
        let junos_tree = Tree::from_str(Platform::JuniperJunos, junos).expect("parse junos");
        let lowered_junos = lower_tree(&junos_tree).expect("lower junos");
        let junos_mgmt = lowered_junos.neutral.effective_management();
        assert_eq!(junos_mgmt.aaa.login_lists.len(), 1);
        assert_eq!(
            junos_mgmt.aaa.login_lists[0].methods,
            vec!["tacplus", "password"]
        );
        assert_eq!(junos_mgmt.observability.snmp.communities.len(), 1);
        assert_eq!(
            junos_mgmt.observability.snmp.communities[0].access_mode,
            "rw"
        );
        assert_eq!(
            junos_mgmt.observability.snmp.communities[0]
                .client_filter
                .as_deref(),
            Some("192.0.2.0/24")
        );

        assert_eq!(
            redact_line_for_platform(
                Platform::FortinetFortios,
                "set psksecret ENC AAAA1111BBBB2222=="
            ),
            "set psksecret ENC <REDACTED>"
        );
    }

    #[test]
    fn lower_tree_model_only_ref_matches_owned_and_full() {
        let ios = "\
hostname edge-1
interface GigabitEthernet0/1
  ip address 10.0.0.1 255.255.255.0
ip route 0.0.0.0 0.0.0.0 10.0.0.254
";
        let tree = Tree::from_str(Platform::CiscoIos, ios).expect("parse ios");
        let full = lower_tree(&tree).expect("full").neutral;
        let by_ref = lower_tree_model_only_ref(&tree).expect("ref").neutral;
        let by_owned = lower_tree_model_only(tree).expect("owned").neutral;
        assert_eq!(by_ref, full);
        assert_eq!(by_owned, full);
    }

    #[test]
    fn nxos_route_map_set_ip_next_hop_and_hmm_track_roundtrip() {
        let cfg = "\
hostname r2
route-map IBGP_IN permit 10
  set ip next-hop 5.5.5.5
  set local-preference 300
track 10 ip route 192.0.2.2/32 reachability hmm
track 20 ip route 10.2.0.0/24 reachability
ip route 10.0.1.0/24 192.0.2.10 track 10
router bgp 65001
  address-family ipv4 unicast
    redistribute rip
";
        let tree = Tree::from_str(Platform::CiscoNxos, cfg).expect("parse nxos");
        let lowered = lower_tree(&tree).expect("lower nxos");
        let policy = lowered
            .neutral
            .policy
            .route_policies
            .get("IBGP_IN")
            .expect("IBGP_IN");
        assert_eq!(
            policy.statements[0].set_next_hop,
            Some("5.5.5.5".parse().expect("ip"))
        );
        assert_eq!(policy.statements[0].set_local_preference, Some(300));
        assert!(lowered.neutral.routing.track_objects.contains_key(&10));
        assert!(lowered.neutral.routing.track_objects.contains_key(&20));
        assert_eq!(lowered.neutral.routing.static_routes[0].track_id, Some(10));
        assert!(lowered.neutral.routing.bgp_processes[0].redistribute_rip);

        let rendered =
            render_tree(&lowered, Platform::CiscoNxos, RenderMode::Strict).expect("render nxos");
        let re = lower_tree(&rendered.tree).expect("re-lower nxos");
        assert_eq!(
            re.neutral.policy.route_policies,
            lowered.neutral.policy.route_policies
        );
        assert_eq!(
            re.neutral.routing.track_objects,
            lowered.neutral.routing.track_objects
        );
        assert_eq!(
            re.neutral.routing.static_routes,
            lowered.neutral.routing.static_routes
        );
        assert_eq!(
            re.neutral.routing.bgp_processes[0].redistribute_rip,
            lowered.neutral.routing.bgp_processes[0].redistribute_rip
        );
    }

    #[test]
    fn ios_dynamic_bgp_listen_range_remote_as_and_redistribute_rip() {
        let cfg = "\
hostname r2
interface FastEthernet0/0
 ip address 2.0.0.1 /30
router bgp 2
 router-id 2.2.2.2
 neighbor r3r4group peer-group
 bgp listen range 2.0.0.0/26 peer-group r3r4group remote-as 3
 redistribute rip
";
        let tree = Tree::from_str(Platform::CiscoIos, cfg).expect("parse ios");
        let lowered = lower_tree(&tree).expect("lower ios");
        let bgp = &lowered.neutral.routing.bgp_processes[0];
        assert_eq!(bgp.dynamic_peer_ranges.len(), 1);
        assert_eq!(
            bgp.dynamic_peer_ranges[0].listen_range,
            "2.0.0.0/26".parse().expect("pfx")
        );
        assert_eq!(bgp.dynamic_peer_ranges[0].peer_group, "r3r4group");
        assert_eq!(bgp.peer_groups["r3r4group"].remote_as, Some(3));
        assert!(bgp.redistribute_rip);
        assert_eq!(
            lowered.neutral.interfaces["FastEthernet0/0"].ipv4_addresses(),
            vec!["2.0.0.1/30".parse().expect("pfx")]
        );

        let rendered =
            render_tree(&lowered, Platform::CiscoIos, RenderMode::Strict).expect("render ios");
        let re = lower_tree(&rendered.tree).expect("re-lower ios");
        assert_eq!(
            re.neutral.routing.bgp_processes,
            lowered.neutral.routing.bgp_processes
        );
    }

    #[test]
    fn junos_evpn_type5_l3_vni_and_vtep_source_roundtrip() {
        let cfg = "\
set interfaces lo0 unit 0 family inet address 172.16.0.1/32
set vlans VLAN100 vlan-id 100
set vlans VLAN100 vxlan vni 10100
set routing-instances TENANT-A instance-type vrf
set routing-instances TENANT-A route-distinguisher 172.16.0.1:10000
set routing-instances TENANT-A vrf-target target:65000:10000
set routing-instances TENANT-A protocols evpn ip-prefix-routes vni 50000
set switch-options vtep-source-interface lo0.0
";
        let tree = Tree::from_str(Platform::JuniperJunos, cfg).expect("parse junos");
        let lowered = lower_tree(&tree).expect("lower junos");

        let l2 = lowered
            .neutral
            .vxlan_vnis()
            .and_then(|m| m.get(&10100))
            .expect("L2 VNI 10100");
        assert!(!l2.is_l3);
        assert_eq!(l2.vlan, Some(100));
        assert_eq!(l2.source_interface.as_deref(), Some("lo0.0"));
        assert_eq!(l2.vtep_ip, Some("172.16.0.1".parse().expect("vtep")));

        let l3 = lowered
            .neutral
            .vxlan_vnis()
            .and_then(|m| m.get(&50000))
            .expect("L3 VNI 50000");
        assert!(l3.is_l3);
        assert_eq!(l3.vrf.as_deref(), Some("TENANT-A"));
        assert_eq!(l3.source_interface.as_deref(), Some("lo0.0"));
        assert_eq!(l3.vtep_ip, Some("172.16.0.1".parse().expect("vtep")));
        assert_eq!(l3.route_distinguisher.as_deref(), Some("172.16.0.1:10000"));
        assert!(
            l3.import_rts.contains("65000:10000") || l3.import_rts.contains("target:65000:10000")
        );

        let rendered = render_tree(&lowered, Platform::JuniperJunos, RenderMode::Strict)
            .expect("render junos");
        let re = lower_tree(&rendered.tree).expect("re-lower junos");
        assert_eq!(re.neutral.vxlan_vnis(), lowered.neutral.vxlan_vnis());
    }

    #[test]
    fn nxos_evpn_l3_vni_one_sided_vrf_rts_and_bgp_vrf_redistribute() {
        let r1_cfg = "\
hostname r1
vrf context tenant
  vni 10001
  rd auto
  address-family ipv4 unicast
    route-target import auto
    route-target import auto evpn
router bgp 65000
  router-id 10.0.3.1
  vrf tenant
    address-family ipv4 unicast
";
        let r2_cfg = "\
hostname r2
route-map all permit 100
vrf context tenant
  vni 10001
  rd auto
  address-family ipv4 unicast
    route-target both auto
    route-target both auto evpn
router bgp 65000
  router-id 10.0.3.2
  vrf tenant
    address-family ipv4 unicast
      redistribute direct route-map all
";
        let r1 = lower_tree(&Tree::from_str(Platform::CiscoNxos, r1_cfg).expect("r1"))
            .expect("lower r1");
        let r2 = lower_tree(&Tree::from_str(Platform::CiscoNxos, r2_cfg).expect("r2"))
            .expect("lower r2");

        let r1_vrf = &r1.neutral.vrfs["tenant"];
        assert!(r1_vrf.import_route_targets.contains("auto"));
        assert!(r1_vrf.export_route_targets.is_empty());

        let r2_vrf = &r2.neutral.vrfs["tenant"];
        assert!(r2_vrf.import_route_targets.contains("auto"));
        assert!(r2_vrf.export_route_targets.contains("auto"));

        let r1_vrf_bgp = r1
            .neutral
            .routing
            .bgp_processes
            .iter()
            .find(|p| p.vrf == "tenant")
            .expect("r1 vrf bgp");
        assert!(!r1_vrf_bgp.redistribute_connected);

        let r2_vrf_bgp = r2
            .neutral
            .routing
            .bgp_processes
            .iter()
            .find(|p| p.vrf == "tenant")
            .expect("r2 vrf bgp");
        assert!(r2_vrf_bgp.redistribute_connected);
        assert_eq!(
            r2_vrf_bgp.redistribute_connected_policy.as_deref(),
            Some("all")
        );

        let rendered = render_tree(&r2, Platform::CiscoNxos, RenderMode::Strict).expect("render");
        let re = lower_tree(&rendered.tree).expect("re-lower");
        assert_eq!(re.neutral.vrfs, r2.neutral.vrfs);
        assert_eq!(
            re.neutral.routing.bgp_processes,
            r2.neutral.routing.bgp_processes
        );
    }

    #[test]
    fn milestone_c_mp_bgp_ipv6_af_peer_symmetry_roundtrip() {
        let cases: &[(Platform, &str)] = &[
            (
                Platform::CiscoIos,
                "\
hostname ios-v6
router bgp 65001
 neighbor 2001:db8::1 remote-as 65002
 address-family ipv6 unicast
  neighbor 2001:db8::1 activate
  neighbor 2001:db8::1 allowas-in 2
  neighbor 2001:db8::1 as-override
  neighbor 2001:db8::1 maximum-prefix 5000 warning-only
 exit-address-family
",
            ),
            (
                Platform::AristaEos,
                "\
hostname eos-v6
router bgp 65001
 neighbor 2001:db8::1 remote-as 65002
 address-family ipv6
  neighbor 2001:db8::1 activate
  neighbor 2001:db8::1 allowas-in 2
  neighbor 2001:db8::1 as-override
  neighbor 2001:db8::1 maximum-prefix 5000 warning-only
",
            ),
            (
                Platform::CiscoNxos,
                "\
hostname nxos-v6
router bgp 65001
 neighbor 2001:db8::1
  remote-as 65002
  address-family ipv6 unicast
   allowas-in 2
   as-override
   maximum-prefix 5000 warning-only
",
            ),
            (
                Platform::CiscoXr,
                "\
hostname xr-v6
router bgp 65001
 neighbor 2001:db8::1
  remote-as 65002
  address-family ipv6 unicast
   allowas-in 2
   as-override
   maximum-prefix 5000 warning-only
",
            ),
            (
                Platform::JuniperJunos,
                "\
set system host-name junos-v6
set routing-options autonomous-system 65001
set protocols bgp group v6-ebgp type external
set protocols bgp group v6-ebgp family inet6 unicast
set protocols bgp group v6-ebgp neighbor 2001:db8::1 peer-as 65002
set protocols bgp group v6-ebgp neighbor 2001:db8::1 loops 3
set protocols bgp group v6-ebgp neighbor 2001:db8::1 as-override
set protocols bgp group v6-ebgp neighbor 2001:db8::1 family inet6 unicast prefix-limit maximum 5000
",
            ),
        ];

        for &(platform, text) in cases {
            let tree = Tree::from_str(platform, text).expect("parse");
            let dev = lower_tree(&tree).expect("lower");
            assert!(
                dev.residual.is_empty(),
                "{platform:?} should have zero ResidualConfig, got: {:?}",
                dev.residual.tree.lines(dev.residual.tree.root, false)
            );

            let bgp = &dev.neutral.routing.bgp_processes[0];
            let v6_ip: std::net::Ipv6Addr = "2001:db8::1".parse().expect("v6");
            let af = if let Some(v6_nbr) = bgp.ipv6_unicast.as_ref().and_then(|u| u.neighbor(v6_ip))
            {
                v6_nbr.af_settings()
            } else {
                bgp.neighbors[&std::net::IpAddr::V6(v6_ip)].af_settings()
            };
            assert_eq!(af.allowas_in, Some(2), "{platform:?} allowas_in");
            assert!(af.as_override, "{platform:?} as_override");
            assert_eq!(
                af.maximum_prefix.map(|m| m.limit),
                Some(5000),
                "{platform:?} maximum_prefix limit"
            );

            let rendered = render_tree(&dev, platform, RenderMode::Strict).expect("render");
            let re = lower_tree(&rendered.tree).expect("re-lower");
            assert_eq!(re.neutral, dev.neutral, "{platform:?} lower(emit(m)) == m");
            assert!(
                re.residual.is_empty(),
                "{platform:?} re-lower zero residual"
            );
        }
    }
}
