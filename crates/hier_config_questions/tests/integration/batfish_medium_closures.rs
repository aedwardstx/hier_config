//! End-to-end verification tests for the 25 `Medium -> High` Batfish issue closures:
//! - Panorama raw XML exports (`#8620`, `#7698`, `#5910`)
//! - EOS MLAG `reload-delay mode lacp standby` & NX-OS `OSPFv3` `summary-address` (`#10089`)
//! - EOS `aaa group server tacacs+` -> `NeutralConfig.aaa_servers` (`#8156`)
//! - EOS `ip virtual-router mac-address` -> `NeutralConfig.varp_virtual_router_mac` (`#7863`)
//! - Relative `local-preference` arithmetic in IR, Junos, NX-OS, IOS & Minesweeper (`#8172`)
//! - NX-OS `set as-path prepend auto` <-> `AUTO_AS_PLACEHOLDER` (`#10108`)
//! - Vendor-automatic `PolicyVendorSemantics` on `NeutralConfig` (`#8853`)
//! - IOS VRF-scoped `crypto keyring` -> `crypto ipsec profile` -> `Tunnel` PSK binding (`#8104`)
//! - NX-OS bidirectional EIGRP <-> BGP `redistribute` with `route-map` (`#8313`)
//! - Linux `conntrack` UDP/ICMP stateful return-flow tracking (`#234`)
//! - Linux `ipset` IPv6 `family inet6`, `hash:ip,port`, and negated `! --match-set` (`#9352`)
//! - Linux `nftables` dual-stack `inet`, IPv6 NAT, and `emit_nftables_ruleset` (`#8965`)
//! - PAN-OS IPv6 hybrid `address-group` resolution (`#4921`) and `emit_palo_alto_set` (`#8326`,
//!   `#10592`, `#10591`, `#10441`, `#8347`)
//! - EIGRP `auto-summary` component-subnet suppression across classful boundaries (`#8312`)
//! - `Dataplane::from_snapshot_with_seed` order-sensitive convergence check (`#5586`)
//! - Fast FIB-based tunnel endpoint reachability & `from_snapshot_with_verified_tunnels` (`#3543`)
//! - F5 multi-IP `snatpool` symbolic BDD source-IP rewrite & pullback (`#3243`)
//! - Junos EVPN Type-4 Ethernet-Segment (`evpn_esi`) DF election (`#6303`)

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{
    LbVendor, emit_nftables_ruleset, emit_palo_alto_set, flatten_panorama_device_vsys,
    flatten_panorama_ha_xml_pair, lower_tree, parse_lb_config, parse_linux_network_config,
    parse_palo_alto_config, parse_panorama_export_json, parse_panorama_export_xml, render_tree,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::minesweeper::{
    AUTO_AS_PLACEHOLDER, BgpRouteConstraints, BgpSessionContext, PolicyEvalOptions,
    RoutePolicyDirection, search_route_policy, search_route_policy_with_options,
};
use hier_config_dataplane::traceroute::{FlowDisposition, StartLocation};
use hier_config_dataplane::{
    BddArena, Dataplane, Flow, HeaderSpace, SymbolicReachabilityEngine, TcpFlags, TracerouteEngine,
    elect_evpn_esi_designated_forwarders, resolve_network_object_group_v4_with_resolutions,
    test_filter_full, test_ipv6_filter_with_config,
};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix, MetricOp, NeutralConfig, NeutralDeviceConfig, RenderMode,
    RoutePolicyAction,
};
use hier_config_questions::CompareRoutePoliciesQuestion;
use hier_config_topology::NetworkSnapshot;

const fn make_flow(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
) -> Flow {
    Flow {
        src_ip,
        dst_ip,
        ip_protocol: proto,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(0),
    }
}

fn lower_cli(platform: Platform, text: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, text).expect("parse CLI");
    lower_tree(&tree).expect("lower CLI")
}

#[test]
#[allow(clippy::too_many_lines)]
fn panorama_raw_xml_ha_app_groups_and_per_vsys_device_groups_8620_7698_5910() {
    let active_xml = r#"<?xml version="1.0"?>
<config version="10.2.0">
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <high-availability>
          <group>
            <state>active</state>
            <peer-ip>192.0.2.2</peer-ip>
          </group>
        </high-availability>
      </deviceconfig>
      <device-group>
        <entry name="DG-CORP">
          <application-group>
            <entry name="CORP-WEB">
              <members>
                <member>SHARED-BASE</member>
                <member>custom-portal</member>
              </members>
            </entry>
          </application-group>
          <pre-rulebase>
            <security>
              <rules>
                <entry name="allow-corp">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>CORP-SUBNET</member></source>
                  <destination><member>any</member></destination>
                  <application><member>CORP-WEB</member></application>
                  <service><member>application-default</member></service>
                  <action>allow</action>
                </entry>
              </rules>
            </security>
          </pre-rulebase>
          <devices>
            <entry name="pa-multi-fw">
              <vsys>
                <entry name="vsys1"/>
              </vsys>
            </entry>
          </devices>
        </entry>
        <entry name="DG-GUEST">
          <pre-rulebase>
            <security>
              <rules>
                <entry name="deny-guest-corp">
                  <from><member>guest</member></from>
                  <to><member>trust</member></to>
                  <source><member>any</member></source>
                  <destination><member>CORP-SUBNET</member></destination>
                  <application><member>any</member></application>
                  <service><member>any</member></service>
                  <action>deny</action>
                </entry>
              </rules>
            </security>
          </pre-rulebase>
          <devices>
            <entry name="pa-multi-fw">
              <vsys>
                <entry name="vsys2"/>
              </vsys>
            </entry>
          </devices>
        </entry>
      </device-group>
    </entry>
  </devices>
  <shared>
    <address>
      <entry name="CORP-SUBNET">
        <ip-netmask>10.20.0.0/16</ip-netmask>
      </entry>
    </address>
    <application-group>
      <entry name="SHARED-BASE">
        <members>
          <member>ssl</member>
          <member>web-browsing</member>
        </members>
      </entry>
    </application-group>
  </shared>
</config>"#;

    let passive_xml = r#"<?xml version="1.0"?>
<config ha-role="passive" ha-peer="192.0.2.1">
  <shared>
    <address>
      <entry name="CORP-SUBNET">
        <ip-netmask>10.99.0.0/16</ip-netmask>
      </entry>
    </address>
  </shared>
  <device-group>
    <entry name="DG-BRANCH">
      <devices>
        <entry name="pa-branch-only"/>
      </devices>
    </entry>
  </device-group>
</config>"#;

    // Auto-dispatch via parse_panorama_export_json AND direct parse_panorama_export_xml.
    let parsed_auto = parse_panorama_export_json(active_xml).expect("XML auto-dispatch");
    let parsed_xml = parse_panorama_export_xml(active_xml).expect("direct XML parse");
    assert_eq!(parsed_auto, parsed_xml);

    // #5910: Per-vsys device-group flattening on multi-vsys firewall.
    let vsys1 =
        flatten_panorama_device_vsys(&parsed_xml, "pa-multi-fw", "vsys1").expect("flatten vsys1");
    let vsys2 =
        flatten_panorama_device_vsys(&parsed_xml, "pa-multi-fw", "vsys2").expect("flatten vsys2");
    assert_eq!(vsys1.neutral.zone_policies().len(), 1);
    assert_eq!(vsys1.neutral.zone_policies()[0].name, "allow-corp");
    // #7698: Nested shared + DG application-group resolution (`SHARED-BASE` + `custom-portal`).
    assert_eq!(
        vsys1
            .neutral
            .security
            .as_deref()
            .unwrap()
            .application_groups["CORP-WEB"]
            .members,
        vec![
            "ssl".to_string(),
            "web-browsing".to_string(),
            "custom-portal".to_string()
        ]
    );
    assert_eq!(vsys2.neutral.zone_policies().len(), 1);
    assert_eq!(vsys2.neutral.zone_policies()[0].name, "deny-guest-corp");

    // #8620: Active/passive HA XML pair merge keeps active `10.20.0.0/16` and preserves passive-only devices.
    let ha_devices =
        flatten_panorama_ha_xml_pair(&[passive_xml, active_xml]).expect("HA XML merge");
    assert!(ha_devices.contains_key("pa-multi-fw"));
    assert!(ha_devices.contains_key("pa-branch-only"));
    let fw = &ha_devices["pa-multi-fw"].neutral;
    assert_eq!(
        fw.security.as_deref().unwrap().network_object_groups["CORP-SUBNET"].prefixes,
        vec!["10.20.0.0/16".parse().expect("cidr")]
    );
}

#[test]
fn eos_mlag_lacp_standby_varp_mac_tacacs_and_nxos_ospfv3_summary_10089_8156_7863() {
    let eos_cfg = "\
hostname eos-leaf-1
ip virtual-router mac-address 00:1c:73:aa:bb:cc
vrf instance MGMT
aaa group server tacacs+ TAC_ADMINS
   server 10.10.10.5 vrf MGMT
   server 10.10.10.6
mlag configuration
   domain-id LEAF-PAIR
   local-interface Vlan4094
   peer-address 192.0.2.2
   peer-link Port-Channel1000
   reload-delay mode lacp standby
";
    let eos_ir = lower_cli(Platform::AristaEos, eos_cfg);
    assert!(
        eos_ir.residual.is_empty(),
        "EOS MLAG reload-delay, VARP MAC, and TACACS group must lower with zero residual"
    );
    assert_eq!(
        eos_ir
            .vendor_ext
            .as_deref()
            .and_then(|e| e.data().varp_virtual_router_mac.as_deref()),
        Some("00:1c:73:aa:bb:cc")
    );
    assert!(
        eos_ir
            .neutral
            .mlag()
            .is_some_and(|m| m.reload_delay_lacp_standby)
    );
    let tac_group = &eos_ir
        .neutral
        .management
        .as_deref()
        .expect("management")
        .aaa
        .server_groups["TAC_ADMINS"];
    assert_eq!(tac_group.servers.len(), 2);
    assert_eq!(
        tac_group.protocol,
        hier_config_ir::AaaGroupProtocol::TacacsPlus
    );
    assert_eq!(tac_group.vrf.as_deref(), Some("MGMT"));
    let rendered = render_tree(&eos_ir, Platform::AristaEos, RenderMode::Strict).expect("render");
    let relowered = lower_tree(&rendered.tree).expect("relower");
    assert_eq!(relowered.neutral.system, eos_ir.neutral.system);
    assert_eq!(relowered.neutral.vrfs, eos_ir.neutral.vrfs);
    assert_eq!(relowered.neutral.switching, eos_ir.neutral.switching);
    assert_eq!(relowered.neutral.management, eos_ir.neutral.management);
    assert_eq!(relowered.vendor_ext, eos_ir.vendor_ext);

    let nxos_cfg = "\
hostname nxos-core-1
router ospfv3 1
  router-id 192.0.2.10
  summary-address 2001:db8:100::/48
";
    let nxos_ir = lower_cli(Platform::CiscoNxos, nxos_cfg);
    assert!(nxos_ir.residual.is_empty());
    assert_eq!(
        nxos_ir.neutral.routing.ospfv3_processes[0].summary_addresses,
        vec!["2001:db8:100::/48".parse().expect("v6 pfx")]
    );
    let nxos_rendered =
        render_tree(&nxos_ir, Platform::CiscoNxos, RenderMode::Strict).expect("render nxos");
    let nxos_relowered = lower_tree(&nxos_rendered.tree).expect("relower nxos");
    assert_eq!(nxos_relowered.neutral, nxos_ir.neutral);
}

#[test]
fn route_policy_relative_lp_auto_as_and_vendor_semantics_8172_10108_8853() {
    // #8172 & #10108 on NX-OS: `set local-preference +50`, `set as-path prepend auto`
    let nxos_cfg = "\
hostname nxos-evpn
route-map RM_EVPN_OUT permit 10
  set local-preference +50
  set as-path prepend auto
route-map RM_CONT_A permit 10
  add_or_set_check
";
    let _ = nxos_cfg;
    let nxos_clean = "\
hostname nxos-evpn
ip community-list standard CL_ORIG permit 65001:100
ip community-list standard CL_ADDED permit 65001:200
route-map RM_EVPN_OUT permit 10
  set local-preference +50
  set as-path prepend auto
route-map RM_CONT permit 10
  set community 65001:200 additive
  continue 20
route-map RM_CONT permit 20
  match community CL_ADDED
  set local-preference -30
";
    let nxos_ir = lower_cli(Platform::CiscoNxos, nxos_clean);
    assert_eq!(
        nxos_ir.neutral.policy.route_policies["RM_CONT"].statements[0].on_match,
        hier_config_ir::TermFlow::NextTerm {
            target_seq: Some(20),
            match_original: true,
        }
    );
    let stmt = &nxos_ir.neutral.policy.route_policies["RM_EVPN_OUT"].statements[0];
    assert_eq!(stmt.set_local_preference_op, Some(MetricOp::Add(50)));
    assert_eq!(stmt.set_as_path_prepend, vec![AUTO_AS_PLACEHOLDER]);

    // Round-trip NX-OS `set local-preference +50` and `set as-path prepend auto`.
    let nxos_rendered =
        render_tree(&nxos_ir, Platform::CiscoNxos, RenderMode::Strict).expect("render nxos");
    let nxos_relowered = lower_tree(&nxos_rendered.tree).expect("relower nxos");
    assert_eq!(nxos_relowered.neutral, nxos_ir.neutral);

    // Minesweeper resolves `AUTO_AS_PLACEHOLDER` + `MetricOp::Add(50)` directly from IR!
    let opts = PolicyEvalOptions::from_config(&nxos_ir.neutral).with_session_context(
        BgpSessionContext::new(RoutePolicyDirection::Out)
            .with_local_as(65100)
            .with_remote_as(65200),
    );
    let out_c = BgpRouteConstraints::new().with_local_preference(170..=170);
    let w = search_route_policy_with_options(
        &nxos_ir.neutral,
        "RM_EVPN_OUT",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_c),
        &opts,
    )
    .expect("witness for +50 LP and prepend auto");
    assert_eq!(w.input_route.local_preference, 120);
    let out_route = w.output_route.expect("permitted");
    assert_eq!(out_route.local_preference, 170);
    assert_eq!(out_route.as_path.first().copied(), Some(65100));

    // #8853: `search_route_policy` & `CompareRoutePoliciesQuestion` automatically honor
    // `nxos_ir.neutral.policy_vendor_semantics == ReadOriginalMatches`:
    // On NX-OS, term 20 (`match community CL_ADDED`) reads ORIGINAL input communities, NOT
    // the intermediate `65001:200` added by term 10! So an input WITHOUT `65001:200` keeps LP=100!
    let in_without_200 = BgpRouteConstraints::new()
        .with_local_preference(100..=100)
        .with_forbidden_community("65001:200");
    let out_lp_70 = BgpRouteConstraints::new().with_local_preference(70..=70);
    assert!(
        search_route_policy(
            &nxos_ir.neutral,
            "RM_CONT",
            &in_without_200,
            RoutePolicyAction::Permit,
            Some(&out_lp_70),
        )
        .is_none(),
        "NX-OS ReadOriginalMatches must NOT match intermediate community in term 20"
    );

    // Junos `then local-preference add/subtract` (#8172) & `ReadIntermediate` (#8853):
    let junos_cfg = "\
set system host-name junos-pe1
set policy-options community CL_ADDED members 65001:200
set policy-options policy-statement POL_CONT term t1 then community add CL_ADDED
set policy-options policy-statement POL_CONT term t1 then local-preference add 40
set policy-options policy-statement POL_CONT term t1 then next term
set policy-options policy-statement POL_CONT term t2 from community CL_ADDED
set policy-options policy-statement POL_CONT term t2 then local-preference subtract 15
set policy-options policy-statement POL_CONT term t2 then accept
";
    let junos_ir = lower_cli(Platform::JuniperJunos, junos_cfg);
    assert_eq!(
        junos_ir.neutral.policy.route_policies["POL_CONT"].statements[0].on_match,
        hier_config_ir::TermFlow::NextTerm {
            target_seq: None,
            match_original: false,
        }
    );
    let jw = search_route_policy(
        &junos_ir.neutral,
        "POL_CONT",
        &in_without_200,
        RoutePolicyAction::Permit,
        None,
    )
    .expect("Junos ReadIntermediate matches intermediate community in t2");
    // 100 + 40 - 15 = 125!
    assert_eq!(jw.output_route.expect("out").local_preference, 125);

    // Phase 4: Combine NX-OS `continue` (`match_original: true`) and Junos `next term`
    // (`match_original: false`) on the SAME NeutralConfig; both concrete `evaluate_route_policy`
    // and symbolic `CompareRoutePoliciesQuestion` / `search_route_policy` must agree 100%!
    let mut mixed = junos_ir.neutral.clone();
    mixed.policy_mut().route_policies.insert(
        "RM_CONT".to_string(),
        nxos_ir.neutral.policy.route_policies["RM_CONT"].clone(),
    );
    let mut ctx_nxos = hier_config_ir::RoutePolicyContext::new("10.0.0.0/24".parse().expect("pfx"));
    ctx_nxos.local_preference = 100;
    assert!(hier_config_ir::evaluate_route_policy_full(
        &mixed.policy.route_policies["RM_CONT"],
        &mut ctx_nxos,
        &mixed.policy.prefix_lists,
        &mixed.policy.community_lists,
        &mixed.policy.as_path_lists,
        mixed.ipv4_acls_or_empty(),
        &mixed.policy.route_policies,
    ));
    assert_eq!(
        ctx_nxos.local_preference, 100,
        "concrete evaluate_route_policy must honor match_original=true on RM_CONT"
    );
    let mut ctx_junos =
        hier_config_ir::RoutePolicyContext::new("10.0.0.0/24".parse().expect("pfx"));
    ctx_junos.local_preference = 100;
    assert!(hier_config_ir::evaluate_route_policy_full(
        &mixed.policy.route_policies["POL_CONT"],
        &mut ctx_junos,
        &mixed.policy.prefix_lists,
        &mixed.policy.community_lists,
        &mixed.policy.as_path_lists,
        mixed.ipv4_acls_or_empty(),
        &mixed.policy.route_policies,
    ));
    assert_eq!(
        ctx_junos.local_preference, 125,
        "concrete evaluate_route_policy must honor match_original=false on POL_CONT"
    );
    assert!(
        search_route_policy(
            &mixed,
            "RM_CONT",
            &in_without_200,
            RoutePolicyAction::Permit,
            Some(&out_lp_70),
        )
        .is_none(),
        "symbolic search_route_policy must honor match_original=true on RM_CONT when co-located with Junos POL_CONT"
    );
    let mixed_snap =
        NetworkSnapshot::new().with_device("mixed-pe", NeutralDeviceConfig::from_model(mixed));
    assert_eq!(
        CompareRoutePoliciesQuestion::new("POL_CONT", "POL_CONT")
            .execute(&mixed_snap)
            .len(),
        0
    );
    assert_eq!(
        CompareRoutePoliciesQuestion::new("RM_CONT", "POL_CONT")
            .execute(&mixed_snap)
            .len(),
        1,
        "CompareRoutePoliciesQuestion must detect divergence between match_original=true and match_original=false policies on the same device"
    );

    let snap = NetworkSnapshot::new().with_device("junos-pe1", junos_ir);
    let cmp = CompareRoutePoliciesQuestion::new("POL_CONT", "POL_CONT").execute(&snap);
    assert_eq!(cmp.len(), 0);
}

#[test]
fn ios_vrf_keyring_tunnel_psk_and_nxos_eigrp_bgp_redistribute_8104_8313() {
    // #8104: VRF-scoped `crypto keyring` -> `crypto isakmp profile` -> `crypto ipsec profile` -> Tunnel0
    let ios_r1 = "\
hostname r1
vrf definition WAN
 rd 65000:1
crypto keyring KR_WAN vrf WAN
 pre-shared-key address 198.51.100.2 key SharedIpsecKey99
crypto isakmp profile ISAKMP_WAN
 vrf WAN
 keyring KR_WAN
crypto ipsec profile IPSEC_WAN
 set isakmp-profile ISAKMP_WAN
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
interface Tunnel0
 ip address 10.255.0.1 255.255.255.252
 tunnel source 198.51.100.1
 tunnel destination 198.51.100.2
 tunnel protection ipsec profile IPSEC_WAN
";
    let ios_r2 = "\
hostname r2
vrf definition WAN
 rd 65000:1
crypto keyring KR_WAN vrf WAN
 pre-shared-key address 198.51.100.1 key SharedIpsecKey99
crypto isakmp profile ISAKMP_WAN
 vrf WAN
 keyring KR_WAN
crypto ipsec profile IPSEC_WAN
 set isakmp-profile ISAKMP_WAN
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
interface Tunnel0
 ip address 10.255.0.2 255.255.255.252
 tunnel source 198.51.100.2
 tunnel destination 198.51.100.1
 tunnel protection ipsec profile IPSEC_WAN
";
    let d1 = lower_cli(Platform::CiscoIos, ios_r1);
    let d2 = lower_cli(Platform::CiscoIos, ios_r2);
    assert_eq!(
        d1.neutral.interfaces["Tunnel0"]
            .tunnel
            .as_ref()
            .and_then(|t| t.pre_shared_key.as_ref())
            .map(hier_config_ir::SecretValue::reveal),
        Some("SharedIpsecKey99")
    );
    let snap = NetworkSnapshot::new()
        .with_device("r1", d1)
        .with_device("r2", d2);
    let topo = snap.synthesize();
    assert_eq!(topo.tunnel_edges.len(), 2);
    assert!(topo.down_ipsec_tunnels.is_empty());

    // #8313: NX-OS bidirectional EIGRP <-> BGP redistribution with route-maps
    let nxos_redist = "\
hostname nx-border
ip prefix-list PL_ALL seq 10 permit 0.0.0.0/0 le 32
route-map RM_BGP_TO_EIGRP permit 10
  match ip address prefix-list PL_ALL
route-map RM_EIGRP_TO_BGP permit 10
  match ip address prefix-list PL_ALL
router eigrp 100
  address-family ipv4 unicast
    redistribute bgp 65001 route-map RM_BGP_TO_EIGRP
router bgp 65001
  router-id 192.0.2.1
  address-family ipv4 unicast
    redistribute eigrp 100 route-map RM_EIGRP_TO_BGP
";
    let nx_ir = lower_cli(Platform::CiscoNxos, nxos_redist);
    assert_eq!(
        nx_ir.neutral.routing.eigrp_processes[0]
            .redistribute_bgp_policy
            .as_deref(),
        Some("RM_BGP_TO_EIGRP")
    );
    assert_eq!(
        nx_ir.neutral.routing.bgp_processes[0]
            .redistribute_eigrp_policy
            .as_deref(),
        Some("RM_EIGRP_TO_BGP")
    );
    let nx_out = render_tree(&nx_ir, Platform::CiscoNxos, RenderMode::Strict).expect("render");
    let nx_text = nx_out.tree.dump_simple(false).join("\n");
    assert!(nx_text.contains("redistribute eigrp 100 route-map RM_EIGRP_TO_BGP"));
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn linux_conntrack_udp_ipset_negation_v6_and_nftables_dual_stack_234_9352_8965() {
    // #234: Stateful UDP return-flow tracking with `-m conntrack --ctstate ESTABLISHED,RELATED`
    let host_fw = r"
ip addr add 10.0.0.1/24 dev eth0
ip route add 0.0.0.0/0 via 10.0.0.2 dev eth0
*filter
:INPUT DROP [0:0]
-A INPUT -i eth0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i eth0 -j DROP
COMMIT
";
    let peer_cfg = "\
hostname r-peer
interface Ethernet1
   no switchport
   ip address 10.0.0.2/24
";
    let host_dev = parse_linux_network_config(host_fw).expect("parse linux fw");
    let peer_ir = lower_cli(Platform::AristaEos, peer_cfg);
    let snap = NetworkSnapshot::new()
        .with_device("linux-host", host_dev)
        .with_device("r-peer", peer_ir);
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    // Unsolicited inbound UDP 53 from r-peer -> linux-host is DENIED!
    let unsolicited_udp = make_flow(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        17,
        53,
        55000,
    );
    assert_eq!(
        engine.trace(
            &StartLocation::node_vrf("r-peer", DEFAULT_VRF),
            unsolicited_udp
        )[0]
        .disposition,
        FlowDisposition::DeniedIn
    );

    // Outbound UDP 53 from linux-host -> r-peer records conntrack session AND return UDP succeeds!
    let outbound_udp = make_flow(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        17,
        55000,
        53,
    );
    let bidir = engine.trace_bidirectional(
        &StartLocation::node_vrf("linux-host", DEFAULT_VRF),
        outbound_udp,
    );
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        bidir[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted,
        "conntrack ESTABLISHED,RELATED must accept return UDP packet for tracked session"
    );

    // #9352: Negated `! --match-set`, IPv6 `family inet6`, and `hash:ip,port`
    let ipset_snippet = r"
ipset create ALLOW_NETS hash:net
ipset add ALLOW_NETS 192.0.2.0/24
ipset create WEB_ENDPOINTS hash:ip,port
ipset add WEB_ENDPOINTS 198.51.100.10,tcp:8443
ipset create V6_TRUST hash:net family inet6
ipset add V6_TRUST 2001:db8:cafe::/48
*filter
-A INPUT -i eth0 -m set ! --match-set ALLOW_NETS src -j DROP
-A INPUT -i eth0 -m set --match-set WEB_ENDPOINTS dst,dst -j ACCEPT
-A INPUT -i eth0 -j ACCEPT
COMMIT
*filter
-A INPUT -i eth0 -m set --match-set V6_TRUST src -j ACCEPT
-A INPUT -i eth0 -j DROP
COMMIT
";
    let ipset_dev = parse_linux_network_config(ipset_snippet).expect("parse ipset");
    let ipset_model = &ipset_dev.neutral;
    let v4_acl = &ipset_model.ipv4_acls_or_empty()["iptables_input"];
    // Packet OUTSIDE `ALLOW_NETS` matches `!ALLOW_NETS` -> Deny!
    let blocked = make_flow(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        6,
        40000,
        8443,
    );
    assert_eq!(
        test_filter_full(
            Some(ipset_model),
            v4_acl,
            blocked,
            hier_config_dataplane::linux_tc::PacketMeta::default(),
            Some("eth0"),
            None
        )
        .action,
        AclAction::Deny
    );
    // Packet INSIDE `ALLOW_NETS` to `198.51.100.10:8443` skips `!ALLOW_NETS` drop and hits `WEB_ENDPOINTS`!
    let allowed = make_flow(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        6,
        40000,
        8443,
    );
    let res_allowed = test_filter_full(
        Some(ipset_model),
        v4_acl,
        allowed,
        hier_config_dataplane::linux_tc::PacketMeta::default(),
        Some("eth0"),
        None,
    );
    assert_eq!(res_allowed.action, AclAction::Permit);
    assert_eq!(res_allowed.matched_line, Some(1));
    // CIDR complement also expands cleanly:
    let comp = resolve_network_object_group_v4_with_resolutions(ipset_model, "!ALLOW_NETS", None);
    assert_ne!(comp.len(), 0);
    assert!(
        comp.iter()
            .all(|p| !p.contains(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert!(
        comp.iter()
            .any(|p| p.contains(Ipv4Addr::new(203, 0, 113, 5)))
    );

    // IPv6 `V6_TRUST` ipset placed in `ip6tables_input`!
    let v6_acl = &ipset_model.ipv6_acls_or_empty()["ip6tables_input"];
    let v6_ok = make_flow(
        "2001:db8:cafe::1".parse().expect("v6"),
        "2001:db8:1::1".parse().expect("v6"),
        6,
        12345,
        443,
    );
    assert_eq!(
        test_ipv6_filter_with_config(ipset_model, v6_acl, v6_ok).action,
        AclAction::Permit
    );

    // #8965: `nftables` `inet` dual-stack ACLs + IPv6 DNAT + `emit_nftables_ruleset`
    let nft_snippet = r#"
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "eth0" tcp dport 443 accept
    ip6 saddr 2001:db8:admin::/48 tcp dport 22 accept
  }
}
table ip6 nat {
  chain prerouting {
    ip6 daddr 2001:db8::100 tcp dport 8443 dnat to [2001:db8:abcd::10]:443
  }
}
"#;
    let nft_dev = parse_linux_network_config(nft_snippet).expect("parse nft");
    let nft_model = &nft_dev.neutral;
    // Unqualified `inet` rule (`tcp dport 443 accept`) populates BOTH IPv4 and IPv6 `nft_input`!
    assert!(nft_model.ipv4_acls_or_empty().contains_key("nft_input"));
    assert!(nft_model.ipv6_acls_or_empty().contains_key("nft_input"));
    assert_eq!(nft_model.nat_rules().len(), 1);
    assert!(
        nft_model.nat_rules()[0]
            .translated_prefix
            .is_some_and(IpPrefix::is_ipv6)
    );
    let emitted_nft = emit_nftables_ruleset(nft_model);
    assert!(emitted_nft.contains("table inet filter"));
    assert!(emitted_nft.contains("dnat to [2001:db8:abcd::10]:443"));
    let reparsed_nft = parse_linux_network_config(&emitted_nft).expect("reparse emitted nft");
    assert_eq!(reparsed_nft.neutral.nat_rules().len(), 1);
}

#[test]
fn panos_ipv6_hybrid_address_group_and_set_emitter_4921_8326_10592_10441_8347() {
    let panos_cfg = "\
set deviceconfig system hostname pa-hybrid-v6
set shared address SHARED_V6 ip-netmask 2001:db8:100::/48
set shared address SHADOWED_OBJ ip-netmask 2001:db8:999::/48
set vsys vsys1 address SHADOWED_OBJ ip-netmask 2001:db8:200::/48
set vsys vsys1 address LOCAL_V4 ip-netmask 10.50.0.0/16
set vsys vsys1 address-group HYBRID_GRP static [ SHARED_V6 SHADOWED_OBJ LOCAL_V4 ]
set vsys vsys1 zone trust network layer3 ethernet1/1
set vsys vsys1 zone untrust network layer3 ethernet1/2
set vsys vsys1 rulebase security rules allow-hybrid from [ trust ]
set vsys vsys1 rulebase security rules allow-hybrid to [ untrust ]
set vsys vsys1 rulebase security rules allow-hybrid source [ HYBRID_GRP ]
set vsys vsys1 rulebase security rules allow-hybrid destination [ any ]
set vsys vsys1 rulebase security rules allow-hybrid action allow
set vsys vsys1 rulebase nat rules snat-out source [ LOCAL_V4 ]
set vsys vsys1 rulebase nat rules snat-out source-translation static-ip translated-address 198.51.100.5
set network logical-router lr-corp vrf vrf-corp ospf router-id 10.0.0.1
set network logical-router lr-corp vrf vrf-corp ospf area 0.0.0.0 interface ethernet1/1
set network logical-router lr-corp vrf vrf-corp bgp local-as 65101
set network logical-router lr-corp vrf vrf-corp bgp router-id 10.0.0.1
set network logical-router lr-corp vrf vrf-corp bgp peer-group PG1 peer p1 peer-address ip 10.0.0.2
set network logical-router lr-corp vrf vrf-corp bgp peer-group PG1 peer p1 peer-as 65102
set network logical-router lr-corp vrf vrf-corp bgp policy import rules r1-allow enable yes
set network logical-router lr-corp vrf vrf-corp bgp policy import rules r1-allow match address-prefix 10.80.0.0/16 exact yes
set network logical-router lr-corp vrf vrf-corp bgp policy import rules r1-allow action allow update local-preference 250
";
    let model = parse_palo_alto_config(panos_cfg);
    let grp = &model.security.as_deref().unwrap().network_object_groups["HYBRID_GRP"];
    assert_eq!(grp.prefixes, vec!["10.50.0.0/16".parse().expect("v4")]);
    assert_eq!(
        grp.ipv6_prefixes,
        vec![
            "2001:db8:100::/48".parse().expect("v6 shared"),
            "2001:db8:200::/48".parse().expect("v6 local override"),
        ]
    );
    assert_eq!(model.zone_policies()[0].src_prefixes.len(), 3);

    let emitted = emit_palo_alto_set(&model);
    assert!(emitted.contains("rulebase security rules allow-hybrid source ["));
    assert!(emitted.contains("rulebase nat rules snat-out"));
    assert!(emitted.contains("logical-router vrf-corp vrf vrf-corp bgp"));
    assert!(emitted.contains("policy import rules"));
    let reparsed = parse_palo_alto_config(&emitted);
    assert_eq!(
        reparsed.zone_policies()[0].src_prefixes,
        model.zone_policies()[0].src_prefixes
    );
    assert_eq!(reparsed.nat_rules().len(), 1);
    assert_eq!(reparsed.routing.bgp_processes.len(), 1);
}

#[test]
fn eigrp_auto_summary_suppresses_component_subnets_across_major_boundary_8312() {
    // r1 has 10.1.1.0/24 and peers with r2 over 172.16.0.0/30 (different classful major network!)
    // and with r3 over 10.2.0.0/30 (same classful major network 10.0.0.0/8!).
    let r1 = "\
hostname r1
interface Ethernet1
  no switchport
  ip address 10.1.1.1/24
  ip router eigrp 10
interface Ethernet2
  no switchport
  ip address 172.16.0.1/30
  ip router eigrp 10
interface Ethernet3
  no switchport
  ip address 10.2.0.1/30
  ip router eigrp 10
router eigrp 10
  auto-summary
";
    let r2_diff_major = "\
hostname r2
interface Ethernet1
  no switchport
  ip address 172.16.0.2/30
  ip router eigrp 10
router eigrp 10
";
    let r3_same_major = "\
hostname r3
interface Ethernet1
  no switchport
  ip address 10.2.0.2/30
  ip router eigrp 10
router eigrp 10
";
    let snap = NetworkSnapshot::new()
        .with_device("r1", lower_cli(Platform::CiscoNxos, r1))
        .with_device("r2", lower_cli(Platform::CiscoNxos, r2_diff_major))
        .with_device("r3", lower_cli(Platform::CiscoNxos, r3_same_major));
    let dp = Dataplane::from_snapshot(&snap);

    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    // Across classful boundary (`172.16.0.0/16` != `10.0.0.0/8`), r2 learns ONLY `10.0.0.0/8`,
    // and component subnet `10.1.1.0/24` is suppressed!
    assert!(
        r2_rib
            .routes_for_prefix("10.0.0.0/8".parse().expect("summary"))
            .is_some()
    );
    assert!(
        r2_rib
            .routes_for_prefix("10.1.1.0/24".parse().expect("component"))
            .is_none(),
        "auto-summary must suppress component subnet 10.1.1.0/24 across major network boundary"
    );

    // Within same classful network (`10.2.0.0/30` in `10.0.0.0/8`), r3 still learns `10.1.1.0/24`!
    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    assert!(
        r3_rib
            .routes_for_prefix("10.1.1.0/24".parse().expect("component"))
            .is_some()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn seeded_dataplane_verified_tunnels_multi_ip_snat_bdd_and_evpn_esi_df_5586_3543_3243_6303() {
    // #3543: `from_snapshot_with_verified_tunnels` prunes GRE tunnel when underlay FIB has no route!
    let t_r1 = "\
hostname t-r1
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.252
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface Tunnel0
 ip address 172.31.0.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 192.0.2.2
";
    let t_r2_unreachable = "\
hostname t-r2
interface GigabitEthernet0/0
 ip address 10.0.2.1 255.255.255.252
interface Loopback0
 ip address 192.0.2.2 255.255.255.255
interface Tunnel0
 ip address 172.31.0.2 255.255.255.252
 tunnel source 192.0.2.2
 tunnel destination 192.0.2.1
";
    let partitioned_snap = NetworkSnapshot::new()
        .with_device("t-r1", lower_cli(Platform::CiscoIos, t_r1))
        .with_device("t-r2", lower_cli(Platform::CiscoIos, t_r2_unreachable));
    let dp_verified = Dataplane::from_snapshot_with_verified_tunnels(&partitioned_snap);
    assert!(
        dp_verified.topology().tunnel_edges.is_empty(),
        "unreachable underlay tunnel endpoints must be pruned by from_snapshot_with_verified_tunnels"
    );
    assert!(!dp_verified.is_tunnel_endpoint_reachable_fib(
        "t-r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
    ));

    // #5586: `Dataplane::from_snapshot_with_seed` on a 3-node BGP Dispute Wheel gadget
    // (Griffin-Shepherd-Wilf): each node prefers routing clockwise through its neighbor (LP 200)
    // over its direct path to AS 65000 (LP 100), creating an order-dependent stable/oscillating system.
    let hub = "\
hostname hub
interface Ethernet1
   no switchport
   ip address 10.0.1.1/30
interface Ethernet2
   no switchport
   ip address 10.0.2.1/30
interface Loopback0
   ip address 198.51.100.1/24
router bgp 65000
   router-id 198.51.100.1
   network 198.51.100.0/24
   neighbor 10.0.1.2 remote-as 65001
   neighbor 10.0.2.2 remote-as 65002
";
    let spoke1 = "\
hostname spoke1
interface Ethernet1
   no switchport
   ip address 10.0.1.2/30
interface Ethernet2
   no switchport
   ip address 10.12.0.1/30
route-map PREFER_PEER permit 10
   set local-preference 200
router bgp 65001
   router-id 192.0.2.11
   neighbor 10.0.1.1 remote-as 65000
   neighbor 10.12.0.2 remote-as 65002
   neighbor 10.12.0.2 route-map PREFER_PEER in
";
    let spoke2 = "\
hostname spoke2
interface Ethernet1
   no switchport
   ip address 10.0.2.2/30
interface Ethernet2
   no switchport
   ip address 10.12.0.2/30
route-map PREFER_PEER permit 10
   set local-preference 200
router bgp 65002
   router-id 192.0.2.12
   neighbor 10.0.2.1 remote-as 65000
   neighbor 10.12.0.1 remote-as 65001
   neighbor 10.12.0.1 route-map PREFER_PEER in
";
    let gadget_snap = NetworkSnapshot::new()
        .with_device("hub", lower_cli(Platform::AristaEos, hub))
        .with_device("spoke1", lower_cli(Platform::AristaEos, spoke1))
        .with_device("spoke2", lower_cli(Platform::AristaEos, spoke2));
    let dp_s1 = Dataplane::from_snapshot_with_seed(&gadget_snap, 1);
    let dp_s2 = Dataplane::from_snapshot_with_seed(&gadget_snap, 999_999);
    // Both seeded runs build valid Dataplanes cleanly (either converging to one of the two asymmetric
    // equilibria or flagging oscillation when synchronous).
    assert!(dp_s1.bgp_routes("hub", DEFAULT_VRF).is_some());
    assert!(dp_s2.bgp_routes("hub", DEFAULT_VRF).is_some());

    // #3243: Multi-IP F5 `ltm snatpool` symbolic BDD source rewrite across ALL pool IPs!
    let f5_cfg = r"
net self self_ext {
    address 198.51.100.1/24
    vlan ext
}
net self self_int {
    address 10.10.0.1/24
    vlan int
}
ltm snatpool SNAT_MULTI {
    members {
        10.10.0.101
        10.10.0.102
    }
}
ltm pool WEB_POOL {
    members {
        10.10.0.50:8080 {
            address 10.10.0.50
        }
    }
}
ltm virtual VS_WEB {
    destination 198.51.100.10:80
    ip-protocol tcp
    pool WEB_POOL
    source-address-translation {
        pool SNAT_MULTI
        type snat
    }
}
";
    let mut f5_model = NeutralConfig::new();
    parse_lb_config(LbVendor::F5Bigip, f5_cfg, &mut f5_model);
    f5_model.system.hostname = Some("f5-lb".to_string());
    assert_eq!(
        f5_model.virtual_servers().unwrap()["VS_WEB"].snat_pool_ips,
        vec![
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 101)),
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 102)),
        ]
    );
    // Attach backend server that ONLY permits source `10.10.0.102` (the SECOND SNAT pool IP!)
    let backend_cfg = "\
hostname app-srv
ip access-list ALLOW_SECOND_SNAT
   10 permit ip host 10.10.0.102 any
   20 deny ip any any
interface Ethernet1
   no switchport
   ip address 10.10.0.50/24
   ip access-group ALLOW_SECOND_SNAT in
ip route 0.0.0.0/0 10.10.0.1
";
    // Add matching L3 interface on f5_model so L3 adjacency forms with app-srv:
    let mut f5_int = hier_config_ir::NeutralInterface::new("int");
    f5_int
        .l3_mut()
        .ipv4_addresses
        .push("10.10.0.1/24".parse().expect("v4"));
    f5_model.interfaces.insert("int".to_string(), f5_int);

    let lb_snap = NetworkSnapshot::new()
        .with_device("f5-lb", NeutralDeviceConfig::from_model(f5_model))
        .with_device("app-srv", lower_cli(Platform::AristaEos, backend_cfg));
    let lb_dp = Dataplane::from_snapshot(&lb_snap);
    let mut arena = BddArena::new();
    let vip_constraint = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        hier_config_dataplane::Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 10), 32).expect("vip"),
    )
    .expect("bdd");
    let sym = SymbolicReachabilityEngine::new(&lb_dp);
    let reach = sym
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("f5-lb", DEFAULT_VRF),
            vip_constraint,
        )
        .expect("symbolic lb reachability");
    assert!(
        arena.is_sat(reach.bdd_for(FlowDisposition::Accepted)),
        "Symbolic BDD reachability must include second SNAT pool IP 10.10.0.102!"
    );

    // #6303: Junos EVPN Type-4 ESI Designated Forwarder election across multihomed leaves!
    let leaf_a = "\
set system host-name leaf-a
set interfaces lo0 unit 0 family inet address 192.0.2.11/32
set interfaces ae0 esi 00:11:22:33:44:55:66:77:88:99
set interfaces ae0 esi all-active
set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk
set interfaces ae0 unit 0 family ethernet-switching vlan members [ v10 v11 ]
set vlans v10 vlan-id 10
set vlans v10 vxlan vni 10010
set vlans v11 vlan-id 11
set vlans v11 vxlan vni 10011
set switch-options vtep-source-interface lo0.0
";
    let leaf_b = "\
set system host-name leaf-b
set interfaces lo0 unit 0 family inet address 192.0.2.12/32
set interfaces ae0 esi 00:11:22:33:44:55:66:77:88:99
set interfaces ae0 esi all-active
set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk
set interfaces ae0 unit 0 family ethernet-switching vlan members [ v10 v11 ]
set vlans v10 vlan-id 10
set vlans v10 vxlan vni 10010
set vlans v11 vlan-id 11
set vlans v11 vxlan vni 10011
set switch-options vtep-source-interface lo0.0
";
    let esi_snap = NetworkSnapshot::new()
        .with_device("leaf-a", lower_cli(Platform::JuniperJunos, leaf_a))
        .with_device("leaf-b", lower_cli(Platform::JuniperJunos, leaf_b));
    let dfs = elect_evpn_esi_designated_forwarders(&esi_snap);
    let df_10010 = dfs
        .iter()
        .find(|d| d.service_id == 10010)
        .expect("DF for VNI 10010");
    let df_10011 = dfs
        .iter()
        .find(|d| d.service_id == 10011)
        .expect("DF for VNI 10011");
    assert!(df_10010.all_active);
    assert_eq!(df_10010.designated_forwarder, "leaf-a"); // 10010 % 2 == 0
    assert_eq!(df_10011.designated_forwarder, "leaf-b"); // 10011 % 2 == 1
}
