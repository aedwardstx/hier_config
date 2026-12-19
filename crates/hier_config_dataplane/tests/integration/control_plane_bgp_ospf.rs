//! Integration tests for dynamic OSPF + eBGP/iBGP control-plane convergence,
//! multi-vendor (Cisco IOS, Arista EOS, Juniper Junos) topologies, `RoutePolicy`
//! steering (local-pref, MED, AS-path prepend, communities, prefix-lists), and
//! bounded oscillation termination.

use std::net::Ipv4Addr;
use std::path::Path;

use hier_config_codecs::lower_tree;
use hier_config_core::Platform;
use hier_config_dataplane::{
    Dataplane, FlowDisposition, MAX_CONTROL_PLANE_ITERATIONS, RouteProtocol, StartLocation,
    TracerouteEngine, TrackEvaluator,
};
use hier_config_ir::{DEFAULT_VRF, NeutralDeviceConfig};
use hier_config_topology::NetworkSnapshot;

use crate::common::{
    dataplane_from_devices, find_upstream_batfish_corpus, icmp_flow_v4, ip_pfx, ip4, parse_device,
};

fn ios_bgp_peer(
    name: &str,
    ip: &str,
    asn: u32,
    rid: &str,
    peer_ip: &str,
    peer_as: u32,
    extra: &str,
) -> NeutralDeviceConfig {
    let raw = format!(
        "\
hostname {name}
interface GigabitEthernet0/0
 ip address {ip} 255.255.255.252
 no shutdown
router bgp {asn}
 bgp router-id {rid}
 neighbor {peer_ip} remote-as {peer_as}
{extra}"
    );
    parse_device(Platform::CiscoIos, &raw)
}

#[test]
fn multi_as_ios_eos_junos_ospf_and_bgp_converges_and_forwards_end_to_end() {
    let r1_cfg = "\
hostname r1
interface Loopback0
 ip address 10.1.0.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 ip ospf cost 10
 no shutdown
router ospf 1
 router-id 10.1.0.1
 passive-interface Loopback0
 network 10.1.0.1 0.0.0.0 area 1
 network 10.0.12.0 0.0.0.3 area 1
";
    let r2_cfg = "\
hostname r2
interface Loopback0
 ip address 10.1.0.2/32
interface Ethernet1
 no switchport
 ip address 10.0.12.2/30
 ip ospf cost 10
interface Ethernet2
 no switchport
 ip address 10.0.23.1/30
 ip ospf cost 10
router ospf 1
 router-id 10.1.0.2
 passive-interface Loopback0
 network 10.1.0.2/32 area 0
 network 10.0.12.0/30 area 1
 network 10.0.23.0/30 area 0
router bgp 65001
 router-id 10.1.0.2
 neighbor 10.1.0.3 remote-as 65001
 neighbor 10.1.0.3 update-source Loopback0
";
    let r3_ios = "\
hostname r3
interface Loopback0
 ip address 10.1.0.3 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.0.23.2 255.255.255.252
 ip ospf cost 10
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.34.1 255.255.255.252
 no shutdown
router ospf 1
 router-id 10.1.0.3
 passive-interface Loopback0
 network 10.1.0.3 0.0.0.0 area 0
 network 10.0.23.0 0.0.0.3 area 0
router bgp 65001
 bgp router-id 10.1.0.3
 neighbor 10.1.0.2 remote-as 65001
 neighbor 10.1.0.2 update-source Loopback0
 neighbor 10.1.0.2 next-hop-self
 neighbor 10.0.34.2 remote-as 65002
 network 10.1.0.1 255.255.255.255
";
    let r4_junos = "\
set system host-name r4
set interfaces ge-0/0/0 unit 0 family inet address 10.0.34.2/30
set interfaces lo0 unit 0 family inet address 198.51.100.1/24
set routing-options router-id 198.51.100.1
set routing-options autonomous-system 65002
set protocols bgp group EBGP type external
set protocols bgp group EBGP neighbor 10.0.34.1 peer-as 65001
";
    let mut r4_dev = parse_device(Platform::JuniperJunos, r4_junos);
    r4_dev.neutral.routing.bgp_processes[0].redistribute_connected = true;

    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::CiscoIos, r1_cfg)),
        ("r2", parse_device(Platform::AristaEos, r2_cfg)),
        ("r3", parse_device(Platform::CiscoIos, r3_ios)),
        ("r4", r4_dev),
    ]);
    assert!(
        dp.report().converged,
        "expected convergence: {:?}",
        dp.report()
    );
    assert_eq!(dp.report().non_convergent_nodes, Vec::<String>::new());

    let r1_to_r3 = dp
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1 rib")
        .routes_for_prefix(ip_pfx("10.1.0.3/32"))
        .expect("r1 learned 10.1.0.3/32");
    assert_eq!(r1_to_r3[0].protocol, RouteProtocol::OspfInterArea);
    assert_eq!(r1_to_r3[0].admin_distance, 110);

    let ext_prefix = ip_pfx("198.51.100.0/24");
    let r3_ext = dp
        .vrf_rib("r3", DEFAULT_VRF)
        .expect("r3 rib")
        .routes_for_prefix(ext_prefix)
        .expect("r3 eBGP route");
    assert_eq!(r3_ext[0].protocol, RouteProtocol::Ebgp);
    assert_eq!(r3_ext[0].admin_distance, 20);

    let r2_ext = dp
        .vrf_rib("r2", DEFAULT_VRF)
        .expect("r2 rib")
        .routes_for_prefix(ext_prefix)
        .expect("r2 iBGP route");
    assert_eq!(r2_ext[0].protocol, RouteProtocol::Ibgp);
    assert_eq!(r2_ext[0].admin_distance, 200);

    let r2_bgp_ext = dp
        .bgp_routes("r2", DEFAULT_VRF)
        .expect("r2 bgp loc-rib")
        .get(&ext_prefix)
        .expect("r2 bgp entry");
    assert_eq!(r2_bgp_ext.as_path, vec![65002]);
    assert_eq!(r2_bgp_ext.next_hop, ip4(10, 1, 0, 3));

    let flow = icmp_flow_v4(Ipv4Addr::new(10, 1, 0, 2), Ipv4Addr::new(198, 51, 100, 1));
    let traces =
        TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf("r2", DEFAULT_VRF), flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hop_nodes: Vec<&str> = traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(hop_nodes, vec!["r2", "r3", "r4"]);
}

#[test]
fn bgp_route_policy_local_pref_med_as_path_and_community_steering() {
    let cust_ios = "\
hostname r_cust
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.2.1 255.255.255.252
 no shutdown
ip prefix-list P_203 seq 10 permit 203.0.113.0/24
ip prefix-list P_198 seq 10 permit 198.18.0.0/24
ip community-list standard C_PREF permit 65001:100
route-map FROM_ISP1 permit 10
 match ip address prefix-list P_203
 match community C_PREF
 set local-preference 250
route-map FROM_ISP1 permit 20
 match ip address prefix-list P_198
route-map FROM_ISP2 permit 10
 match ip address prefix-list P_203
 set local-preference 150
route-map FROM_ISP2 permit 20
 match ip address prefix-list P_198
router bgp 65000
 bgp router-id 10.0.0.1
 neighbor 10.0.1.2 remote-as 65001
 neighbor 10.0.1.2 route-map FROM_ISP1 in
 neighbor 10.0.2.2 remote-as 65002
 neighbor 10.0.2.2 route-map FROM_ISP2 in
";
    let make_isp = |host, octet, asn, rm_extra| {
        format!(
            "\
hostname {host}
interface Ethernet1
 no switchport
 ip address 10.0.{octet}.2/30
interface Loopback0
 ip address 203.0.113.{octet}/24
interface Loopback1
 ip address 198.18.0.{octet}/24
route-map TO_CUST permit 10
{rm_extra}router bgp {asn}
 router-id 10.0.{octet}.2
 neighbor 10.0.{octet}.1 remote-as 65000
 neighbor 10.0.{octet}.1 route-map TO_CUST out
 network 203.0.113.0/24
 network 198.18.0.0/24
"
        )
    };
    let isp1_eos = make_isp(
        "r_isp1",
        1,
        65001,
        " set metric 10\n set community 65001:100 additive\n",
    );
    let isp2_eos = make_isp(
        "r_isp2",
        2,
        65002,
        " set metric 50\n set as-path prepend 65002\n",
    );

    let dp = dataplane_from_devices([
        ("r_cust", parse_device(Platform::CiscoIos, cust_ios)),
        ("r_isp1", parse_device(Platform::AristaEos, &isp1_eos)),
        ("r_isp2", parse_device(Platform::AristaEos, &isp2_eos)),
    ]);
    assert!(dp.report().converged);

    let bgp = dp.bgp_routes("r_cust", DEFAULT_VRF).expect("cust bgp");
    let r203 = bgp
        .get(&ip_pfx("203.0.113.0/24"))
        .expect("203.0.113.0/24 learned");
    assert_eq!(r203.next_hop, ip4(10, 0, 1, 2));
    assert_eq!(r203.local_preference, 250);
    assert!(r203.communities.contains("65001:100"));

    let r198 = bgp
        .get(&ip_pfx("198.18.0.0/24"))
        .expect("198.18.0.0/24 learned");
    assert_eq!(r198.next_hop, ip4(10, 0, 1, 2));
    assert_eq!(r198.as_path, vec![65001]);
    assert_eq!(r198.med, 10);
}

#[test]
fn bgp_bad_gadget_oscillation_hits_iteration_cap_and_reports_non_convergent_nodes() {
    let r0 = "\
hostname r0
interface Loopback0
 ip address 192.0.2.1/24
interface Ethernet1
 no switchport
 ip address 10.0.1.1/30
interface Ethernet2
 no switchport
 ip address 10.0.2.1/30
interface Ethernet3
 no switchport
 ip address 10.0.3.1/30
router bgp 65000
 router-id 10.0.0.0
 neighbor 10.0.1.2 remote-as 65001
 neighbor 10.0.2.2 remote-as 65002
 neighbor 10.0.3.2 remote-as 65003
 network 192.0.2.0/24
";
    let gadget = |idx, e2, e3, hi_peer, hi_as, lo_peer, lo_as| {
        format!(
            "\
hostname r{idx}
interface Ethernet1
 no switchport
 ip address 10.0.{idx}.2/30
interface Ethernet2
 no switchport
 ip address {e2}
interface Ethernet3
 no switchport
 ip address {e3}
route-map PREF_HIGH permit 10
 set local-preference 200
router bgp {}
 router-id 10.0.0.{idx}
 neighbor 10.0.{idx}.1 remote-as 65000
 neighbor {hi_peer} remote-as {hi_as}
 neighbor {hi_peer} route-map PREF_HIGH in
 neighbor {lo_peer} remote-as {lo_as}
",
            65000 + idx
        )
    };

    let snap = NetworkSnapshot::new()
        .with_device("r0", parse_device(Platform::AristaEos, r0))
        .with_device(
            "r1",
            parse_device(
                Platform::AristaEos,
                &gadget(
                    1,
                    "10.1.12.1/30",
                    "10.1.31.2/30",
                    "10.1.12.2",
                    65002,
                    "10.1.31.1",
                    65003,
                ),
            ),
        )
        .with_device(
            "r2",
            parse_device(
                Platform::AristaEos,
                &gadget(
                    2,
                    "10.1.12.2/30",
                    "10.1.23.1/30",
                    "10.1.23.2",
                    65003,
                    "10.1.12.1",
                    65001,
                ),
            ),
        )
        .with_device(
            "r3",
            parse_device(
                Platform::AristaEos,
                &gadget(
                    3,
                    "10.1.23.2/30",
                    "10.1.31.1/30",
                    "10.1.31.2",
                    65001,
                    "10.1.23.1",
                    65002,
                ),
            ),
        );

    const { assert!(MAX_CONTROL_PLANE_ITERATIONS >= 16) };
    let dp = Dataplane::from_snapshot_with_max_iterations(&snap, 12);
    assert!(!dp.report().converged);
    assert_eq!(dp.report().iterations, 12);
    assert_eq!(
        dp.report().non_convergent_nodes,
        vec!["r1".to_string(), "r2".to_string(), "r3".to_string()]
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn bgp_ios_peer_group_route_reflector_acl_and_expanded_community_convergence() {
    let as1border1 = "\
hostname as1border1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 203.0.113.1 255.255.255.192
interface GigabitEthernet1/0
 ip address 198.51.100.1 255.255.255.252
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor as2 peer-group
 neighbor as2 remote-as 65002
 neighbor 198.51.100.2 peer-group as2
 address-family ipv4
  network 203.0.113.0 mask 255.255.255.192
  neighbor as2 send-community
  neighbor as2 route-map as2_to_as1 in
  neighbor as2 route-map as1_to_as2 out
  neighbor 198.51.100.2 activate
 exit-address-family
ip community-list expanded as2_community permit _2:
access-list 101 permit ip host 203.0.113.0 host 255.255.255.192
route-map as1_to_as2 permit 1
 match ip address 101
 set metric 50
 set community 1:2 additive
route-map as2_to_as1 permit 100
 match community as2_community
 set local-preference 350
";
    let as2border1 = "\
hostname as2border1
interface Loopback0
 ip address 192.0.2.2 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
interface GigabitEthernet1/0
 ip address 198.51.100.5 255.255.255.252
router ospf 1
 router-id 192.0.2.2
 redistribute connected subnets
 network 192.0.2.0 0.0.0.255 area 1
 network 198.51.100.4 0.0.0.3 area 1
router bgp 65002
 bgp router-id 192.0.2.2
 neighbor as1 peer-group
 neighbor as1 remote-as 65001
 neighbor as2 peer-group
 neighbor as2 remote-as 65002
 neighbor 192.0.2.3 peer-group as2
 neighbor 192.0.2.3 update-source Loopback0
 neighbor 198.51.100.1 peer-group as1
 address-family ipv4
  aggregate-address 203.0.113.128 255.255.255.128 summary-only
  neighbor as1 send-community
  neighbor as1 route-map as1_to_as2 in
  neighbor as1 route-map as2_to_as1 out
  neighbor as2 send-community
  neighbor 192.0.2.3 activate
  neighbor 198.51.100.1 activate
 exit-address-family
ip community-list expanded as1_community permit _1:
ip prefix-list outbound_routes seq 5 permit 203.0.113.128/25 ge 25
route-map as2_to_as1 permit 2
 match ip address prefix-list outbound_routes
 set metric 50
 set community 2:1 additive
route-map as1_to_as2 permit 100
 match community as1_community
 set local-preference 350
 set community 1:2 additive
";
    let as2core1 = "\
hostname as2core1
interface Loopback0
 ip address 192.0.2.3 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
interface GigabitEthernet2/0
 ip address 198.51.100.9 255.255.255.252
router ospf 1
 router-id 192.0.2.3
 network 192.0.2.0 0.0.0.255 area 1
 network 198.51.100.4 0.0.0.3 area 1
 network 198.51.100.8 0.0.0.3 area 1
router bgp 65002
 bgp router-id 192.0.2.3
 neighbor as2 peer-group
 neighbor as2 remote-as 65002
 neighbor 192.0.2.2 peer-group as2
 neighbor 192.0.2.2 update-source Loopback0
 neighbor 192.0.2.4 peer-group as2
 neighbor 192.0.2.4 update-source Loopback0
 address-family ipv4
  neighbor as2 send-community
  neighbor as2 route-reflector-client
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.4 activate
 exit-address-family
";
    let as2dist1 = "\
hostname as2dist1
interface Loopback0
 ip address 192.0.2.4 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.10 255.255.255.252
interface GigabitEthernet2/0
 ip address 198.51.100.13 255.255.255.252
router ospf 1
 router-id 192.0.2.4
 redistribute connected subnets
 network 192.0.2.0 0.0.0.255 area 1
 network 198.51.100.8 0.0.0.3 area 1
router bgp 65002
 bgp router-id 192.0.2.4
 neighbor as2 peer-group
 neighbor as2 remote-as 65002
 neighbor dept peer-group
 neighbor dept remote-as 65003
 neighbor 192.0.2.3 peer-group as2
 neighbor 192.0.2.3 update-source Loopback0
 neighbor 198.51.100.14 peer-group dept
 address-family ipv4
  neighbor as2 send-community
  neighbor dept send-community
  neighbor dept route-map dept_to_as2dist in
  neighbor dept route-map as2dist_to_dept out
  neighbor 192.0.2.3 activate
  neighbor 198.51.100.14 activate
 exit-address-family
ip community-list expanded dept_community permit _65003:
access-list 105 permit ip host 203.0.113.0 host 255.255.255.192
route-map as2dist_to_dept permit 100
 match ip address 105
 set metric 50
 set community 2:65003 additive
route-map dept_to_as2dist permit 100
 match community dept_community
 set local-preference 350
";
    let as2dept1 = "\
hostname as2dept1
interface Loopback0
 ip address 192.0.2.5 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.14 255.255.255.252
interface GigabitEthernet2/0
 ip address 203.0.113.129 255.255.255.192
router bgp 65003
 bgp router-id 192.0.2.5
 neighbor as2 peer-group
 neighbor as2 remote-as 65002
 neighbor 198.51.100.13 peer-group as2
 address-family ipv4
  network 203.0.113.128 mask 255.255.255.192
  neighbor as2 send-community
  neighbor as2 route-map as2_to_dept in
  neighbor as2 route-map dept_to_as2 out
  neighbor 198.51.100.13 activate
 exit-address-family
ip community-list expanded as2_community permit _2:
access-list 102 permit ip host 203.0.113.128 host 255.255.255.192
route-map dept_to_as2 permit 100
 match ip address 102
 set metric 50
 set community 65003:2 additive
route-map as2_to_dept permit 100
 match community as2_community
 set local-preference 350
";

    let dp = dataplane_from_devices([
        ("as1border1", parse_device(Platform::CiscoIos, as1border1)),
        ("as2border1", parse_device(Platform::CiscoIos, as2border1)),
        ("as2core1", parse_device(Platform::CiscoIos, as2core1)),
        ("as2dist1", parse_device(Platform::CiscoIos, as2dist1)),
        ("as2dept1", parse_device(Platform::CiscoIos, as2dept1)),
    ]);
    assert!(dp.report().converged, "control plane must converge");

    let (p_26, p_25) = (ip_pfx("203.0.113.128/26"), ip_pfx("203.0.113.128/25"));
    let as2b1_bgp = dp.bgp_routes("as2border1", DEFAULT_VRF).expect("as2b1 bgp");
    assert!(
        as2b1_bgp.contains_key(&p_26),
        "RR reflected /26 to as2border1"
    );
    assert!(as2b1_bgp.contains_key(&p_25), "aggregate /25 originated");

    let as1b1_bgp = dp.bgp_routes("as1border1", DEFAULT_VRF).expect("as1b1 bgp");
    assert_eq!(
        as1b1_bgp
            .get(&p_25)
            .expect("as1border1 learned /25")
            .local_preference,
        350
    );
    assert!(
        !as1b1_bgp.contains_key(&p_26),
        "summary-only suppressed /26"
    );

    let r_as1 = dp
        .bgp_routes("as2dept1", DEFAULT_VRF)
        .expect("dept bgp")
        .get(&ip_pfx("203.0.113.0/26"))
        .expect("as2dept1 learned 203.0.113.0/26");
    assert_eq!(r_as1.local_preference, 350);

    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("as1border1", DEFAULT_VRF),
        icmp_flow_v4(
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(203, 0, 113, 129),
        ),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hop_nodes: Vec<&str> = traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(
        hop_nodes,
        vec![
            "as1border1",
            "as2border1",
            "as2core1",
            "as2dist1",
            "as2dept1"
        ]
    );
}

#[test]
fn bgp_confederation_preserves_intra_attrs_and_strips_on_external_export() {
    let r1 = "\
hostname r1
interface Loopback0
 ip address 203.0.113.1/24
interface Ethernet1
 no switchport
 ip address 198.51.100.1/30
route-map SET_LP permit 10
 set local-preference 250
 set metric 42
router bgp 65001
 router-id 192.0.2.1
 bgp confederation identifier 64510
 bgp confederation peers 65002
 neighbor 198.51.100.2 remote-as 65002
 neighbor 198.51.100.2 route-map SET_LP out
 network 203.0.113.0/24
";
    let r2 = "\
hostname r2
interface Ethernet1/1
 no switchport
 ip address 198.51.100.2/30
 no shutdown
interface Ethernet1/2
 no switchport
 ip address 198.51.100.5/30
 no shutdown
router bgp 65002
 router-id 192.0.2.2
 confederation identifier 64510
 confederation peers 65001
 neighbor 198.51.100.1
  remote-as 65001
  address-family ipv4 unicast
 neighbor 198.51.100.6
  remote-as 64496
  address-family ipv4 unicast
";
    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::AristaEos, r1)),
        ("r2", parse_device(Platform::CiscoNxos, r2)),
        (
            "r3",
            ios_bgp_peer(
                "r3",
                "198.51.100.6",
                64496,
                "192.0.2.3",
                "198.51.100.5",
                64510,
                "",
            ),
        ),
    ]);
    assert!(dp.report().converged);

    let p203 = ip_pfx("203.0.113.0/24");
    let r2_route = dp
        .bgp_routes("r2", DEFAULT_VRF)
        .expect("r2 bgp")
        .get(&p203)
        .expect("r2 learned 203.0.113.0/24");
    assert_eq!(r2_route.local_preference, 250);
    assert_eq!(r2_route.med, 42);
    assert_eq!(r2_route.as_path, Vec::<u32>::new());
    assert_eq!(r2_route.confed_as_path, vec![65001]);

    let r3_route = dp
        .bgp_routes("r3", DEFAULT_VRF)
        .expect("r3 bgp")
        .get(&p203)
        .expect("r3 learned 203.0.113.0/24");
    assert_eq!(r3_route.as_path, vec![64510]);
    assert_eq!(r3_route.confed_as_path, Vec::<u32>::new());
    assert_eq!(r3_route.local_preference, 100);
}

#[test]
fn bgp_dynamic_listen_range_default_originate_local_as_allowas_in_and_remove_private_as() {
    let r1 = "\
hostname r1
interface Loopback0
 ip address 203.0.113.1 255.255.255.0
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 no shutdown
router bgp 65530
 bgp router-id 192.0.2.1
 neighbor 198.51.100.2 remote-as 65002
 network 203.0.113.0 mask 255.255.255.0
";
    let r2 = "\
hostname r2
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 no shutdown
route-map DENY_ALL deny 10
route-map PERMIT_ALL permit 10
router bgp 65002
 bgp router-id 192.0.2.2
 bgp listen range 198.51.100.0/30 peer-group DYN_PEERS
 neighbor DYN_PEERS peer-group
 neighbor DYN_PEERS remote-as 65530
 neighbor 198.51.100.6 remote-as 65003
 neighbor 198.51.100.6 local-as 64500 no-prepend replace-as
 neighbor 198.51.100.6 remove-private-as
 neighbor 198.51.100.6 default-originate
 neighbor 198.51.100.6 route-map PERMIT_ALL out
";
    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::CiscoIos, r1)),
        ("r2", parse_device(Platform::CiscoIos, r2)),
        (
            "r3",
            ios_bgp_peer(
                "r3",
                "198.51.100.6",
                65003,
                "192.0.2.3",
                "198.51.100.5",
                64500,
                " neighbor 198.51.100.5 allowas-in 1\n",
            ),
        ),
    ]);
    assert!(dp.report().converged);

    let r3_bgp = dp.bgp_routes("r3", DEFAULT_VRF).expect("r3 bgp");
    assert_eq!(
        r3_bgp.get(&ip_pfx("203.0.113.0/24")).expect("203").as_path,
        vec![64500]
    );
    assert_eq!(
        r3_bgp.get(&ip_pfx("0.0.0.0/0")).expect("default").as_path,
        vec![64500]
    );
}

#[test]
fn bgp_weight_multipath_relax_backup_routes_and_add_path() {
    let make_p = |idx, eth_ip, asn, peer_ip| {
        format!(
            "\
hostname p{idx}
interface Loopback0
 ip address 203.0.113.{idx}/24
interface Ethernet1
 no switchport
 ip address {eth_ip}/30
router bgp {asn}
 router-id 192.0.2.{idx}
 neighbor {peer_ip} remote-as 65000
 network 203.0.113.0/24
"
        )
    };
    let p1 = make_p(1, "198.51.100.1", 65001, "198.51.100.2");
    let p2 = make_p(2, "198.51.100.5", 65002, "198.51.100.6");
    let rr = "\
hostname rr
interface Ethernet1
 no switchport
 ip address 198.51.100.2/30
interface Ethernet2
 no switchport
 ip address 198.51.100.6/30
interface Ethernet3
 no switchport
 ip address 198.51.100.9/30
router bgp 65000
 router-id 192.0.2.10
 bgp bestpath as-path multipath-relax
 maximum-paths 2
 neighbor 198.51.100.1 remote-as 65001
 neighbor 198.51.100.5 remote-as 65002
 neighbor 198.51.100.10 remote-as 65000
 neighbor 198.51.100.10 route-reflector-client
 neighbor 198.51.100.10 next-hop-self
 neighbor 198.51.100.10 additional-paths send
";
    let client = "\
hostname client
interface Ethernet1
 no switchport
 ip address 198.51.100.10/30
router bgp 65000
 router-id 192.0.2.20
 neighbor 198.51.100.9 remote-as 65000
 neighbor 198.51.100.9 additional-paths receive
";
    let dp = dataplane_from_devices([
        ("p1", parse_device(Platform::AristaEos, &p1)),
        ("p2", parse_device(Platform::AristaEos, &p2)),
        ("rr", parse_device(Platform::AristaEos, rr)),
        ("client", parse_device(Platform::AristaEos, client)),
    ]);
    assert!(dp.report().converged);

    let p203 = ip_pfx("203.0.113.0/24");
    assert_eq!(
        dp.bgp_multipath_routes("rr", DEFAULT_VRF)
            .expect("rr mp")
            .get(&p203)
            .expect("rr mp 203")
            .len(),
        2
    );
    assert_eq!(
        dp.vrf_rib("rr", DEFAULT_VRF)
            .expect("rr rib")
            .routes_for_prefix(p203)
            .expect("rr rib 203")
            .len(),
        2
    );
    assert_eq!(
        dp.backup_bgp_routes("rr", DEFAULT_VRF)
            .expect("rr backups")
            .get(&p203)
            .expect("backups")
            .len(),
        2
    );
    assert_eq!(
        dp.backup_bgp_routes("client", DEFAULT_VRF)
            .expect("client backups")
            .get(&p203)
            .expect("client add-path")
            .len(),
        2
    );

    let rr_weight = "\
hostname rr
interface Ethernet1
 no switchport
 ip address 198.51.100.2/30
interface Ethernet2
 no switchport
 ip address 198.51.100.6/30
route-map HIGH_LP permit 10
 set local-preference 300
router bgp 65000
 router-id 192.0.2.10
 neighbor 198.51.100.1 remote-as 65001
 neighbor 198.51.100.1 weight 500
 neighbor 198.51.100.5 remote-as 65002
 neighbor 198.51.100.5 route-map HIGH_LP in
";
    let dp_w = dataplane_from_devices([
        ("p1", parse_device(Platform::AristaEos, &p1)),
        ("p2", parse_device(Platform::AristaEos, &p2)),
        ("rr", parse_device(Platform::AristaEos, rr_weight)),
    ]);
    let winner = dp_w
        .bgp_routes("rr", DEFAULT_VRF)
        .expect("rr bgp")
        .get(&p203)
        .expect("winner");
    assert_eq!(winner.weight, 500);
    assert_eq!(winner.peer_ip, ip4(198, 51, 100, 1));
}

#[test]
fn bgp_distribute_list_routemap_continue_and_track_evaluator_failover() {
    let r_track = "\
hostname r-track
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 no shutdown
track 1 ip sla 10 reachability
track 2 interface GigabitEthernet0/0 line-protocol
ip route 203.0.113.0 255.255.255.0 198.51.100.2 10 track 1
ip route 203.0.113.0 255.255.255.0 198.51.100.6 200
";
    let snap = NetworkSnapshot::new().with_device("r1", parse_device(Platform::CiscoIos, r_track));
    let p203 = ip_pfx("203.0.113.0/24");

    for (up, expected_ad) in [(true, 10u8), (false, 200)] {
        let dp = Dataplane::from_snapshot_with_tracks(
            &snap,
            &TrackEvaluator::new().with_override(1, up),
        );
        let r = dp
            .vrf_rib("r1", DEFAULT_VRF)
            .expect("rib")
            .routes_for_prefix(p203)
            .expect("route");
        assert_eq!(r[0].admin_distance, expected_ad);
    }

    let exp = "\
hostname exp
interface Loopback0
 ip address 203.0.113.1 255.255.255.255
interface Loopback1
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 no shutdown
ip prefix-list ONLY_203 seq 10 permit 203.0.113.1/32
ip community-list standard DROP_C permit 65001:999
route-map CONT_OUT permit 10
 match ip address prefix-list ONLY_203
 set community 65001:100 65001:999 additive
 continue 30
route-map CONT_OUT deny 20
route-map CONT_OUT permit 30
 set comm-list DROP_C delete
 set origin igp
 set tag 4242
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor 198.51.100.2 remote-as 65002
 neighbor 198.51.100.2 route-map CONT_OUT out
 neighbor 198.51.100.2 distribute-list ONLY_203 out
 redistribute connected
";
    let dp2 = dataplane_from_devices([
        ("exp", parse_device(Platform::CiscoIos, exp)),
        (
            "imp",
            ios_bgp_peer(
                "imp",
                "198.51.100.2",
                65002,
                "192.0.2.2",
                "198.51.100.1",
                65001,
                "",
            ),
        ),
    ]);
    assert!(dp2.report().converged);
    let imp_bgp = dp2.bgp_routes("imp", DEFAULT_VRF).expect("imp bgp");
    let r_ok = imp_bgp
        .get(&ip_pfx("203.0.113.1/32"))
        .expect("203.0.113.1/32 permitted via continue");
    assert_eq!(r_ok.origin, hier_config_dataplane::BgpOrigin::Igp);
    assert_eq!(r_ok.tag, Some(4242));
    assert!(r_ok.communities.contains("65001:100"));
    assert!(!r_ok.communities.contains("65001:999"));
    assert!(!imp_bgp.contains_key(&ip_pfx("192.0.2.1/32")));
}

#[test]
fn recursive_multihop_bgp_nexthop_resolution_and_cycle_guard() {
    let r1 = "\
hostname r1
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 no shutdown
ip route 192.0.2.2 255.255.255.255 198.51.100.2
ip route 192.0.2.3 255.255.255.255 192.0.2.2
ip route 192.0.2.98 255.255.255.255 192.0.2.99
ip route 192.0.2.99 255.255.255.255 192.0.2.98
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor 198.51.100.2 remote-as 65001
";
    let r2 = "\
hostname r2
interface Loopback0
 ip address 203.0.113.1 255.255.255.0
interface Loopback1
 ip address 198.18.0.1 255.255.255.0
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 no shutdown
ip prefix-list P_GOOD seq 10 permit 203.0.113.0/24
ip prefix-list P_CYCLE seq 10 permit 198.18.0.0/24
route-map NH_TEST permit 10
 match ip address prefix-list P_GOOD
 set ip next-hop 192.0.2.3
route-map NH_TEST permit 20
 match ip address prefix-list P_CYCLE
 set ip next-hop 192.0.2.98
router bgp 65001
 bgp router-id 192.0.2.2
 neighbor 198.51.100.1 remote-as 65001
 neighbor 198.51.100.1 route-map NH_TEST out
 network 203.0.113.0 mask 255.255.255.0
 network 198.18.0.0 mask 255.255.255.0
";
    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::CiscoIos, r1)),
        ("r2", parse_device(Platform::CiscoIos, r2)),
    ]);
    assert!(dp.report().converged);

    let r1_bgp = dp.bgp_routes("r1", DEFAULT_VRF).expect("r1 bgp");
    assert!(r1_bgp.contains_key(&ip_pfx("203.0.113.0/24")));
    assert!(!r1_bgp.contains_key(&ip_pfx("198.18.0.0/24")));
}

#[test]
fn conditional_default_originate_junos_policy_chain_and_all_track_kinds() {
    let orig = "\
hostname orig
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 198.51.100.9 255.255.255.252
 no shutdown
ip route 203.0.113.10 255.255.255.255 Null0
ip prefix-list P_PRESENT seq 10 permit 203.0.113.10/32
ip prefix-list P_MISSING seq 10 permit 203.0.113.99/32
route-map RM_COND_OK permit 10
 match ip address prefix-list P_PRESENT
route-map RM_COND_MISS permit 10
 match ip address prefix-list P_MISSING
route-map RM_SET_DEF permit 10
 set community 65001:777 additive
 set as-path prepend 65099
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor 198.51.100.2 remote-as 65002
 neighbor 198.51.100.2 default-originate route-map RM_COND_OK
 neighbor 198.51.100.6 remote-as 65003
 neighbor 198.51.100.6 default-originate route-map RM_COND_MISS
 neighbor 198.51.100.10 remote-as 65004
 neighbor 198.51.100.10 default-originate route-map RM_SET_DEF
 neighbor 198.51.100.10 send-community
";
    let l1 = "\
hostname l1
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 no shutdown
ip prefix-list ALLOW_DEF seq 10 permit 0.0.0.0/0
router bgp 65002
 bgp router-id 192.0.2.2
 neighbor 198.51.100.1 remote-as 65001
 neighbor 198.51.100.1 distribute-list ALLOW_DEF in
";
    let dp = dataplane_from_devices([
        ("orig", parse_device(Platform::CiscoIos, orig)),
        ("l1", parse_device(Platform::CiscoIos, l1)),
        (
            "l2",
            ios_bgp_peer(
                "l2",
                "198.51.100.6",
                65003,
                "192.0.2.3",
                "198.51.100.5",
                65001,
                "",
            ),
        ),
        (
            "l3",
            ios_bgp_peer(
                "l3",
                "198.51.100.10",
                65004,
                "192.0.2.4",
                "198.51.100.9",
                65001,
                "",
            ),
        ),
    ]);
    assert!(dp.report().converged);
    let p0 = ip_pfx("0.0.0.0/0");
    assert!(
        dp.bgp_routes("l1", DEFAULT_VRF)
            .expect("l1")
            .contains_key(&p0)
    );
    assert!(
        dp.bgp_routes("l2", DEFAULT_VRF)
            .is_none_or(|m| !m.contains_key(&p0))
    );
    let l3_def = dp
        .bgp_routes("l3", DEFAULT_VRF)
        .expect("l3")
        .get(&p0)
        .expect("l3 def");
    assert!(l3_def.communities.contains("65001:777"));
    assert_eq!(l3_def.as_path, vec![65001, 65099]);

    let track_cfg = "\
hostname r-tracks
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 shutdown
track 1 interface GigabitEthernet0/0 line-protocol
track 2 interface GigabitEthernet0/1 line-protocol
track 3 ip route 198.51.100.0 255.255.255.252 reachability
track 4 ip route 203.0.113.0 255.255.255.0 reachability
track 5 ip sla 100 reachability
ip route 192.0.2.10 255.255.255.255 198.51.100.2 track 1
ip route 192.0.2.20 255.255.255.255 198.51.100.2 track 2
ip route 192.0.2.30 255.255.255.255 198.51.100.2 track 3
ip route 192.0.2.40 255.255.255.255 198.51.100.2 track 4
ip route 192.0.2.50 255.255.255.255 198.51.100.2 track 5
";
    let t_dev = parse_device(Platform::CiscoIos, track_cfg);
    let ribs = hier_config_dataplane::compute_device_ribs_with_tracks(
        &t_dev.neutral,
        &TrackEvaluator::new(),
    );
    let rib = ribs.get(DEFAULT_VRF).expect("default rib");
    for (cidr, expected) in [
        ("192.0.2.10/32", true),
        ("192.0.2.20/32", false),
        ("192.0.2.30/32", true),
        ("192.0.2.40/32", false),
        ("192.0.2.50/32", true),
    ] {
        assert_eq!(rib.routes_for_prefix(ip_pfx(cidr)).is_some(), expected);
    }
}

#[test]
fn junos_export_policy_chain_and_local_as_without_replace_as() {
    let j_exp = "\
set system host-name j-exp
set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/30
set interfaces lo0 unit 0 family inet address 203.0.113.1/24
set routing-options router-id 192.0.2.1
set routing-options autonomous-system 65001
set policy-options prefix-list PL_NONE 198.18.0.0/24
set policy-options prefix-list PL_OK 203.0.113.0/24
set policy-options policy-statement P_FIRST term t1 from prefix-list PL_NONE
set policy-options policy-statement P_FIRST term t1 then accept
set policy-options policy-statement P_SECOND term t1 from prefix-list PL_OK
set policy-options policy-statement P_SECOND term t1 then metric 77
set policy-options policy-statement P_SECOND term t1 then accept
set protocols bgp group EBGP type external
set protocols bgp group EBGP export P_FIRST
set protocols bgp group EBGP export P_SECOND
set protocols bgp group EBGP neighbor 198.51.100.2 peer-as 65002
set protocols bgp group EBGP neighbor 198.51.100.2 local-as 65099
";
    let mut j_dev = parse_device(Platform::JuniperJunos, j_exp);
    j_dev.neutral.routing.bgp_processes[0].redistribute_connected = true;
    let dp_j = dataplane_from_devices([
        ("j-exp", j_dev),
        (
            "peer-ios",
            ios_bgp_peer(
                "peer-ios",
                "198.51.100.2",
                65002,
                "192.0.2.2",
                "198.51.100.1",
                65099,
                " maximum-paths 2\n",
            ),
        ),
    ]);
    assert!(dp_j.report().converged);
    let learned = dp_j
        .bgp_routes("peer-ios", DEFAULT_VRF)
        .expect("peer bgp")
        .get(&ip_pfx("203.0.113.0/24"))
        .expect("learned via Junos policy chain");
    assert_eq!(learned.med, 77);
    assert_eq!(learned.as_path, vec![65099, 65001]);
}

// ---------------------------------------------------------------------------
// Upstream Batfish corpus validation tests (`#[ignore]`)
// ---------------------------------------------------------------------------

fn load_corpus_config(corpus: &Path, rel_path: &str, platform: Platform) -> NeutralDeviceConfig {
    let raw = std::fs::read_to_string(corpus.join(rel_path))
        .unwrap_or_else(|e| panic!("read {rel_path}: {e}"));
    let cleaned: String = raw
        .lines()
        .filter(|line| line.trim() != "exit-address-family")
        .collect::<Vec<_>>()
        .join("\n");
    let tree = hier_config_core::config_from_text(platform, &cleaned)
        .unwrap_or_else(|e| panic!("parse {rel_path}: {e:?}"));
    lower_tree(&tree).unwrap_or_else(|e| panic!("lower {rel_path}: {e:?}"))
}

fn corpus_dp(corpus: &Path, base: &str, nodes: &[(&str, Platform)]) -> Dataplane {
    dataplane_from_devices(nodes.iter().map(|&(name, plat)| {
        (
            name,
            load_corpus_config(corpus, &format!("{base}/{name}"), plat),
        )
    }))
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_bgp_and_rpl_testrigs() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping upstream_batfish_bgp_and_rpl_testrigs: .cache/batfish-corpus not found"
        );
        return;
    };
    let res = "projects/batfish/src/test/resources/org/batfish";

    // 1. route-reflection/rrrc
    {
        let dp = corpus_dp(
            &corpus,
            &format!("{res}/dataplane/ibdp/route-reflection/rrrc/configs"),
            &[
                ("rr", Platform::CiscoIos),
                ("rrcb", Platform::CiscoIos),
                ("rrcm", Platform::CiscoIos),
                ("nrrcb", Platform::CiscoIos),
                ("nrrcm", Platform::CiscoIos),
            ],
        );
        assert!(dp.report().converged, "rrrc must converge");
        assert!(
            dp.bgp_routes("rr", DEFAULT_VRF)
                .expect("rr bgp")
                .contains_key(&ip_pfx("4.0.0.0/32"))
        );
    }

    // 2. bgp-confederation-arista-nxos
    {
        let base = format!("{res}/dataplane/ibdp/bgp-confederation-arista-nxos/configs");
        let a1 = load_corpus_config(&corpus, &format!("{base}/a1"), Platform::AristaEos);
        let n2 = load_corpus_config(&corpus, &format!("{base}/n2"), Platform::CiscoNxos);
        let x = load_corpus_config(&corpus, &format!("{base}/x"), Platform::CiscoIos);
        assert_eq!(
            a1.neutral.routing.bgp_processes[0].confederation_id,
            Some(64510)
        );
        assert_eq!(
            n2.neutral.routing.bgp_processes[0].confederation_id,
            Some(64510)
        );
        let dp = dataplane_from_devices([("a1", a1), ("n2", n2), ("x", x)]);
        assert!(
            dp.report().converged,
            "bgp-confederation-arista-nxos must converge"
        );
    }

    // 3. bgp-local-pref-ebgp
    {
        let dp = corpus_dp(
            &corpus,
            &format!("{res}/dataplane/ibdp/bgp-local-pref-ebgp/configs"),
            &[("r1", Platform::CiscoIos), ("r2", Platform::CiscoIos)],
        );
        assert!(dp.report().converged);
        let r2_route = dp
            .bgp_routes("r2", DEFAULT_VRF)
            .expect("r2 bgp")
            .get(&ip_pfx("100.0.0.0/8"))
            .expect("r2 learned 100.0.0.0/8");
        assert_eq!(
            r2_route.local_preference, 100,
            "eBGP resets local-pref to 100"
        );
    }

    // 4. arista-bgp-default-originate
    {
        let dp = corpus_dp(
            &corpus,
            &format!("{res}/vendor/arista/grammar/snapshots/arista-bgp-default-originate/configs"),
            &[
                ("arista-originator", Platform::AristaEos),
                ("ios-listener", Platform::CiscoIos),
            ],
        );
        assert!(dp.report().converged);
        let p0 = ip_pfx("0.0.0.0/0");
        let r_vrf1 = dp
            .bgp_routes("ios-listener", "VRF1")
            .expect("VRF1")
            .get(&p0)
            .expect("VRF1 def");
        assert!(r_vrf1.communities.contains("111:222"));
        assert!(r_vrf1.communities.contains("333:444"));
        assert_eq!(r_vrf1.as_path, vec![1, 1234]);
        let r_vrf2 = dp
            .bgp_routes("ios-listener", "VRF2")
            .expect("VRF2")
            .get(&p0)
            .expect("VRF2 def");
        assert!(
            r_vrf2.communities.is_empty(),
            "send-community not enabled on VRF2"
        );
        assert!(
            dp.bgp_routes("ios-listener", "VRF3")
                .and_then(|m| m.get(&p0))
                .is_none()
        );
        assert!(
            dp.bgp_routes("ios-listener", "VRF4")
                .and_then(|m| m.get(&p0))
                .is_some()
        );
    }

    // 5. arista-bgp-local-as
    {
        let base = format!("{res}/vendor/arista/grammar/snapshots/arista-bgp-local-as/configs");
        let r1 = load_corpus_config(&corpus, &format!("{base}/r1"), Platform::AristaEos);
        let mut r2 = load_corpus_config(&corpus, &format!("{base}/r2"), Platform::AristaEos);
        r2.neutral.routing.bgp_processes[0].redistribute_connected = true;
        let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
        assert!(dp.report().converged);
        let r_lo = dp
            .bgp_routes("r1", DEFAULT_VRF)
            .expect("r1 bgp")
            .get(&ip_pfx("2.2.2.2/32"))
            .expect("r1 learned r2 loopback via local-as 2");
        assert_eq!(r_lo.as_path, vec![2]);
    }

    // 6. arista-bgp-multipath-relax
    {
        let base =
            format!("{res}/vendor/arista/grammar/snapshots/arista-bgp-multipath-relax/configs");
        let disabled = load_corpus_config(
            &corpus,
            &format!("{base}/arista_disabled"),
            Platform::AristaEos,
        );
        let enabled = load_corpus_config(
            &corpus,
            &format!("{base}/arista_enabled"),
            Platform::AristaEos,
        );
        assert!(!disabled.neutral.routing.bgp_processes[0].multipath_relax);
        assert_eq!(enabled.neutral.routing.bgp_processes[0].local_as, 1);
    }

    // 7. arista-bgp-remove-private-as
    {
        let dp = corpus_dp(
            &corpus,
            &format!("{res}/vendor/arista/grammar/snapshots/arista-bgp-remove-private-as/configs"),
            &[
                ("r1", Platform::AristaEos),
                ("r2", Platform::AristaEos),
                ("r3", Platform::AristaEos),
            ],
        );
        assert!(dp.report().converged);
        let r3_route = dp
            .bgp_routes("r3", DEFAULT_VRF)
            .expect("r3 bgp")
            .get(&ip_pfx("1.1.1.1/32"))
            .expect("r3 learned 1.1.1.1/32");
        assert_eq!(
            r3_route.as_path,
            vec![2],
            "private AS 65530 must be stripped"
        );
    }

    // 8. bgp-routemap-with-continue
    {
        let dp = corpus_dp(
            &corpus,
            &format!("{res}/grammar/cisco/testrigs/bgp-routemap-with-continue/configs"),
            &[
                ("exporter", Platform::CiscoIos),
                ("importer", Platform::CiscoIos),
            ],
        );
        assert!(dp.report().converged);
        let imp_bgp = dp
            .bgp_routes("importer", DEFAULT_VRF)
            .expect("importer bgp");
        assert!(imp_bgp.contains_key(&ip_pfx("1.1.1.1/32")));
        assert!(!imp_bgp.contains_key(&ip_pfx("1.1.1.2/31")));
    }
}
