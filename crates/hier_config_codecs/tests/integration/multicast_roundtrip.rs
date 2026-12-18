//! Multi-vendor lossless round-trip integration tests for IP, BGP (`MBGP` / `NG-MVPN`),
//! MPLS (`mLDP` / `BIER`), and `EVPN SMET` multicast codecs.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{lower_tree, lower_tree_with_opts, multicast_codecs, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    BitStringLength, DEFAULT_VRF, LoweringOptions, MvpnSignalingMode, PimMode, PmsiTunnelSpec,
    RenderMode,
};

fn assert_zero_residual_roundtrip(
    platform: Platform,
    config: &str,
) -> hier_config_ir::NeutralDeviceConfig {
    let tree = Tree::from_str(platform, config).expect("parse config");
    let ndc = lower_tree(&tree).expect("lower tree");
    assert!(
        ndc.residual.is_empty(),
        "expected zero residuals for {platform:?}, got:\n{}",
        ndc.residual
            .tree
            .lines(ndc.residual.tree.root, false)
            .join("\n")
    );
    let rendered = render_tree(&ndc, platform, RenderMode::Strict).expect("render tree");
    let re_lowered = lower_tree(&rendered.tree).expect("re-lower rendered tree");
    assert_eq!(
        ndc.model.multicast, re_lowered.model.multicast,
        "multicast IR must survive lossless round-trip on {platform:?}"
    );
    ndc
}

#[test]
fn cisco_ios_native_pim_msdp_mroute_mbgp_and_mvpn_roundtrip() {
    let cfg = "\
ip multicast-routing
ip multicast multipath s-g-hash
ip pim rp-address 10.255.0.1 RP_ACL override
ip pim ssm default
ip pim bsr-candidate Loopback0 30 64
ip pim rp-candidate Loopback0 group-list RP_ACL priority 100
ip pim anycast-rp 10.255.0.1 10.0.0.2
ip mroute 192.168.10.0/24 10.0.12.2 GigabitEthernet0/1 10
ip msdp originator-id Loopback0
ip msdp peer 10.0.0.2 connect-source Loopback0
ip msdp mesh-group ANYCAST 10.0.0.2
ip msdp password peer 10.0.0.2 msdp-secret-key
ip igmp snooping vlan 100 querier address 10.100.0.1
ip igmp snooping vlan 100 mrouter interface GigabitEthernet0/1
mpls mldp
interface GigabitEthernet0/1
 ip pim sparse-mode
 ip pim dr-priority 100
 ip pim bfd
 ip multicast boundary BOUNDARY_ACL
 ip igmp version 3
 ip igmp static-group 232.1.1.1 source 192.168.10.5
vrf definition CUST_A
 mdt default mpls mldp
 mdt overlay use-bgp
 mdt data ingress-replication threshold 500 list HIGH_RATE
router bgp 65001
 address-family ipv4 multicast
  network 192.168.10.0/24
  neighbor 10.0.12.2 activate
  neighbor 10.0.12.2 route-map MBGP_IN in
 address-family ipv4 mvpn
  retain route-target all
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.2 route-reflector-client
";
    let ndc = assert_zero_residual_roundtrip(Platform::CiscoIos, cfg);
    let mcast = ndc.model.multicast.as_deref().expect("multicast lowered");
    let def = mcast.vrfs.get(DEFAULT_VRF).expect("default vrf");
    assert!(def.enabled);
    assert!(def.ssm_enabled);
    assert_eq!(def.rp_config.static_rps.len(), 1);
    assert_eq!(def.static_mroutes.len(), 1);
    let msdp = def.msdp.as_ref().expect("msdp");
    assert_eq!(msdp.peers.len(), 1);
    assert_eq!(
        msdp.peers[0].password.as_ref().map(|s| s.reveal()),
        Some("msdp-secret-key")
    );
    let icfg = mcast.interfaces.get("GigabitEthernet0/1").expect("iface");
    assert_eq!(icfg.pim_mode, Some(PimMode::Sparse));
    assert_eq!(icfg.dr_priority, 100);
    assert_eq!(icfg.static_joins.len(), 1);
    let cust = mcast.vrfs.get("CUST_A").expect("CUST_A");
    let mvpn = cust.mvpn.as_ref().expect("mvpn");
    assert_eq!(mvpn.mode, MvpnSignalingMode::BgpNgMvpnRfc6514);
    assert!(matches!(
        mvpn.default_mdt_or_ipmsi,
        Some(PmsiTunnelSpec::MldpP2mp { .. })
    ));
    assert_eq!(mvpn.data_mdt_or_spmsi.len(), 1);
    assert!(mcast.mbgp.as_ref().is_some_and(|m| m.neighbors.len() == 1));
    assert!(
        mcast
            .mvpn_bgp
            .as_ref()
            .is_some_and(|m| m.retain_route_target_all)
    );
}

#[test]
fn cisco_xr_multicast_mldp_and_bier_roundtrip() {
    let cfg = "\
multicast-routing
 address-family ipv4
 vrf CUST_B
  address-family ipv4
   mdt default bier sub-domain 0 bsl 256
   mdt overlay use-bgp
router pim
 address-family ipv4
  rp-address 10.255.0.1
  interface GigabitEthernet0/0/0/0
   enable
   dr-priority 50
router igmp
 interface GigabitEthernet0/0/0/0
  version 3
  static-group 239.1.1.1
mpls ldp
 mldp
  mofrr
  recursive-forwarding
bier
 sub-domain 0
  bfr-id 1
  bfr-prefix 10.0.0.1/32
  bit-string-length 256
  encapsulation mpls 16000 16015
";
    let ndc = assert_zero_residual_roundtrip(Platform::CiscoXr, cfg);
    let mcast = ndc.model.multicast.as_deref().expect("xr multicast");
    let mpls = mcast.mpls.as_ref().expect("mpls multicast");
    assert!(mpls.mldp_enabled);
    assert!(mpls.mldp_mofrr);
    assert!(mpls.mldp_recursive_fec);
    let sd0 = mpls.bier_domains.get(&0).expect("bier sd 0");
    assert_eq!(sd0.bfr_id, 1);
    assert_eq!(sd0.bsl, BitStringLength::Bsl256);
}

#[test]
fn arista_eos_and_juniper_junos_and_nxos_multicast_roundtrip() {
    let eos_cfg = "\
router multicast
 ipv4
  routing
router pim sparse-mode
 ipv4
  rp address 10.255.0.1 239.0.0.0/8
  ssm range standard
interface Ethernet1
 pim ipv4 sparse-mode
";
    let eos_ndc = assert_zero_residual_roundtrip(Platform::AristaEos, eos_cfg);
    assert!(
        eos_ndc
            .model
            .multicast
            .as_deref()
            .is_some_and(|m| m.interfaces.contains_key("Ethernet1"))
    );

    let junos_cfg = "\
set protocols pim rp static address 10.255.0.1
set protocols pim interface ge-0/0/0.0 mode sparse-mode
set protocols pim interface ge-0/0/0.0 priority 10
set routing-instances CUST_C protocols mvpn
set routing-instances CUST_C provider-tunnel ldp-p2mp
";
    let junos_ndc = assert_zero_residual_roundtrip(Platform::JuniperJunos, junos_cfg);
    let cust_c = junos_ndc
        .model
        .multicast
        .as_deref()
        .and_then(|m| m.vrfs.get("CUST_C"))
        .expect("CUST_C");
    assert!(cust_c.mvpn.is_some());

    let nxos_cfg = "\
feature pim
feature ngmvpn
ip pim rp-address 10.255.0.1
evpn
 igmp-snooping proxy smet
 oism
";
    let nxos_ndc = assert_zero_residual_roundtrip(Platform::CiscoNxos, nxos_cfg);
    let evpn = nxos_ndc
        .model
        .multicast
        .as_deref()
        .and_then(|m| m.evpn.as_ref())
        .expect("nxos evpn multicast");
    assert!(evpn.smet_enabled);
    assert!(evpn.oism_enabled);
}

#[test]
fn forwarding_only_mode_skips_multicast_allocation_when_requested() {
    let cfg = "ip multicast-routing\nip pim rp-address 10.255.0.1\n";
    let tree = Tree::from_str(Platform::CiscoIos, cfg).expect("parse");
    let ndc = lower_tree_with_opts(&tree, LoweringOptions::forwarding_only()).expect("lower");
    assert!(
        ndc.model.multicast.is_none(),
        "ForwardingOnly must not allocate MulticastConfig"
    );
}

#[test]
fn frr_and_sros_standalone_multicast_parsers_populate_ir() {
    let mut frr_model = hier_config_ir::NeutralConfig::new();
    multicast_codecs::lower_frr_multicast_lines(
        "ip pim rp-address 10.255.0.1\ninterface eth0\n ip pim\n ip igmp\n ip igmp join 239.1.1.1\n",
        &mut frr_model,
    );
    let fm = frr_model.multicast.as_deref().expect("frr multicast");
    assert_eq!(
        fm.interfaces.get("eth0").and_then(|i| i.pim_mode),
        Some(PimMode::Sparse)
    );
    assert_eq!(
        fm.interfaces["eth0"].igmp_join_groups[0].group,
        IpAddr::V4(Ipv4Addr::new(239, 1, 1, 1))
    );

    let mut sros_model = hier_config_ir::NeutralConfig::new();
    multicast_codecs::lower_sros_multicast_lines(
        "vprn 100\n pim\n  address 10.255.0.1\n exit\n mvpn\n  mldp\n exit\n",
        &mut sros_model,
    );
    let sm = sros_model.multicast.as_deref().expect("sros multicast");
    assert!(
        sm.vrfs
            .get("vprn-100")
            .and_then(|v| v.mvpn.as_ref())
            .is_some()
    );
}
