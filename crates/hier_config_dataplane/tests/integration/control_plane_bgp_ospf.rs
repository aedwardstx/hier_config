//! Integration tests for dynamic OSPF + eBGP/iBGP control-plane convergence,
//! multi-vendor (Cisco IOS, Arista EOS, Juniper Junos) topologies, `RoutePolicy`
//! steering (local-pref, MED, AS-path prepend, communities, prefix-lists), and
//! bounded oscillation termination.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, MAX_CONTROL_PLANE_ITERATIONS, RouteProtocol, StartLocation,
    TcpFlags, TracerouteEngine,
};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, NeutralDeviceConfig};
use hier_config_topology::NetworkSnapshot;

fn parse_device(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

#[test]
#[allow(clippy::too_many_lines)]
fn multi_as_ios_eos_junos_ospf_and_bgp_converges_and_forwards_end_to_end() {
    // Topology:
    //   AS 65001: r1 (Cisco IOS, Area 1) -- OSPF Area 1 -- r2 (Arista EOS, ABR Area 1 + Area 0, iBGP)
    //             r2 -- OSPF Area 0 -- r3 (Cisco IOS, Area 0, iBGP + eBGP to AS 65002)
    //   AS 65002: r4 (Juniper Junos, eBGP to r3) advertising 198.51.100.0/24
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
    // Add connected redistribution on r4 so 198.51.100.0/24 is originated into BGP.
    let mut r4_dev = parse_device(Platform::JuniperJunos, r4_junos);
    r4_dev.neutral.routing.bgp_processes[0].redistribute_connected = true;

    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1_cfg))
        .with_device("r2", parse_device(Platform::AristaEos, r2_cfg))
        .with_device("r3", parse_device(Platform::CiscoIos, r3_ios))
        .with_device("r4", r4_dev);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(
        dp.report().converged,
        "expected convergence: {:?}",
        dp.report()
    );
    assert_eq!(dp.report().non_convergent_nodes, Vec::<String>::new());

    // Verify OSPF inter-area propagation: r1 (Area 1) learned r3's Loopback0 (Area 0) via ABR r2.
    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    let r3_lo: IpPrefix = "10.1.0.3/32".parse().expect("prefix");
    let r1_to_r3 = r1_rib
        .routes_for_prefix(r3_lo)
        .expect("r1 learned 10.1.0.3/32");
    assert_eq!(r1_to_r3[0].protocol, RouteProtocol::OspfInterArea);
    assert_eq!(r1_to_r3[0].admin_distance, 110);

    // Verify eBGP on r3 (AD 20) and iBGP on r2 (AD 200) for 198.51.100.0/24.
    let ext_prefix: IpPrefix = "198.51.100.0/24".parse().expect("prefix");
    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    let r3_ext = r3_rib.routes_for_prefix(ext_prefix).expect("r3 eBGP route");
    assert_eq!(r3_ext[0].protocol, RouteProtocol::Ebgp);
    assert_eq!(r3_ext[0].admin_distance, 20);

    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    let r2_ext = r2_rib.routes_for_prefix(ext_prefix).expect("r2 iBGP route");
    assert_eq!(r2_ext[0].protocol, RouteProtocol::Ibgp);
    assert_eq!(r2_ext[0].admin_distance, 200);

    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp loc-rib");
    let r2_bgp_ext = r2_bgp.get(&ext_prefix).expect("r2 bgp entry");
    assert_eq!(r2_bgp_ext.as_path, vec![65002]);
    assert_eq!(r2_bgp_ext.next_hop, IpAddr::V4(Ipv4Addr::new(10, 1, 0, 3)));

    // Concrete traceroute from r2 -> r4 (198.51.100.1) traverses r2 -> r3 -> r4 and is Accepted!
    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let traces =
        TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf("r2", DEFAULT_VRF), flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hop_nodes: Vec<&str> = traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(hop_nodes, vec!["r2", "r3", "r4"]);
}

#[test]
fn bgp_route_policy_local_pref_med_as_path_and_community_steering() {
    // r_cust (AS 65000) peers with two upstreams:
    //   - r_isp1 (AS 65001) advertising 203.0.113.0/24 with community 65001:100 and MED 10
    //   - r_isp2 (AS 65002) advertising 203.0.113.0/24 with AS-path prepend [65002, 65002]
    // r_cust applies import policy setting local-preference 250 on community 65001:100 from ISP1
    // and local-preference 150 on ISP2 -> ISP1 wins despite any other attributes.
    // We also test a second prefix 198.18.0.0/24 where both have LP 100 and equal AS-path length,
    // so lower MED (10 vs 50) deterministically selects ISP1.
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

    let isp1_eos = "\
hostname r_isp1
interface Ethernet1
 no switchport
 ip address 10.0.1.2/30
interface Loopback0
 ip address 203.0.113.1/24
interface Loopback1
 ip address 198.18.0.1/24
route-map TO_CUST permit 10
 set metric 10
 set community 65001:100 additive
router bgp 65001
 router-id 10.0.1.2
 neighbor 10.0.1.1 remote-as 65000
 neighbor 10.0.1.1 route-map TO_CUST out
 network 203.0.113.0/24
 network 198.18.0.0/24
";

    let isp2_eos = "\
hostname r_isp2
interface Ethernet1
 no switchport
 ip address 10.0.2.2/30
interface Loopback0
 ip address 203.0.113.2/24
interface Loopback1
 ip address 198.18.0.2/24
route-map TO_CUST permit 10
 set metric 50
 set as-path prepend 65002
router bgp 65002
 router-id 10.0.2.2
 neighbor 10.0.2.1 remote-as 65000
 neighbor 10.0.2.1 route-map TO_CUST out
 network 203.0.113.0/24
 network 198.18.0.0/24
";

    let snap = NetworkSnapshot::new()
        .with_device("r_cust", parse_device(Platform::CiscoIos, cust_ios))
        .with_device("r_isp1", parse_device(Platform::AristaEos, isp1_eos))
        .with_device("r_isp2", parse_device(Platform::AristaEos, isp2_eos));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let bgp = dp.bgp_routes("r_cust", DEFAULT_VRF).expect("cust bgp");
    let p203: IpPrefix = "203.0.113.0/24".parse().expect("p203");
    let r203 = bgp.get(&p203).expect("203.0.113.0/24 learned");
    assert_eq!(r203.next_hop, IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)));
    assert_eq!(r203.local_preference, 250);
    assert!(r203.communities.contains("65001:100"));

    let p198: IpPrefix = "198.18.0.0/24".parse().expect("p198");
    let r198 = bgp.get(&p198).expect("198.18.0.0/24 learned");
    assert_eq!(r198.next_hop, IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)));
    assert_eq!(r198.as_path, vec![65001]);
    assert_eq!(r198.med, 10);
}

#[test]
fn bgp_bad_gadget_oscillation_hits_iteration_cap_and_reports_non_convergent_nodes() {
    // Classic Griffin-Wilfong "Bad Gadget" 3-AS oscillation around destination AS 65000:
    //   AS 65001 prefers AS 65002 (LP 200) over direct AS 65000 (LP 100)
    //   AS 65002 prefers AS 65003 (LP 200) over direct AS 65000 (LP 100)
    //   AS 65003 prefers AS 65001 (LP 200) over direct AS 65000 (LP 100)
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

    let r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 10.0.1.2/30
interface Ethernet2
 no switchport
 ip address 10.1.12.1/30
interface Ethernet3
 no switchport
 ip address 10.1.31.2/30
route-map PREF_HIGH permit 10
 set local-preference 200
router bgp 65001
 router-id 10.0.0.1
 neighbor 10.0.1.1 remote-as 65000
 neighbor 10.1.12.2 remote-as 65002
 neighbor 10.1.12.2 route-map PREF_HIGH in
 neighbor 10.1.31.1 remote-as 65003
";

    let r2 = "\
hostname r2
interface Ethernet1
 no switchport
 ip address 10.0.2.2/30
interface Ethernet2
 no switchport
 ip address 10.1.12.2/30
interface Ethernet3
 no switchport
 ip address 10.1.23.1/30
route-map PREF_HIGH permit 10
 set local-preference 200
router bgp 65002
 router-id 10.0.0.2
 neighbor 10.0.2.1 remote-as 65000
 neighbor 10.1.12.1 remote-as 65001
 neighbor 10.1.23.2 remote-as 65003
 neighbor 10.1.23.2 route-map PREF_HIGH in
";

    let r3 = "\
hostname r3
interface Ethernet1
 no switchport
 ip address 10.0.3.2/30
interface Ethernet2
 no switchport
 ip address 10.1.23.2/30
interface Ethernet3
 no switchport
 ip address 10.1.31.1/30
route-map PREF_HIGH permit 10
 set local-preference 200
router bgp 65003
 router-id 10.0.0.3
 neighbor 10.0.3.1 remote-as 65000
 neighbor 10.1.23.1 remote-as 65002
 neighbor 10.1.31.2 remote-as 65001
 neighbor 10.1.31.2 route-map PREF_HIGH in
";

    let snap = NetworkSnapshot::new()
        .with_device("r0", parse_device(Platform::AristaEos, r0))
        .with_device("r1", parse_device(Platform::AristaEos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
        .with_device("r3", parse_device(Platform::AristaEos, r3));

    // Bound with explicit small cap and verify default cap constant too.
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
    // Mini Batfish example topology using RFC 5737 test ranges:
    //   as1border1 (AS65001) --eBGP-- as2border1 (AS65002) --iBGP/OSPF-- as2core1 (RR, AS65002)
    //     --iBGP/OSPF-- as2dist1 (AS65002) --eBGP-- as2dept1 (AS65003)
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

    let snap = NetworkSnapshot::new()
        .with_device("as1border1", parse_device(Platform::CiscoIos, as1border1))
        .with_device("as2border1", parse_device(Platform::CiscoIos, as2border1))
        .with_device("as2core1", parse_device(Platform::CiscoIos, as2core1))
        .with_device("as2dist1", parse_device(Platform::CiscoIos, as2dist1))
        .with_device("as2dept1", parse_device(Platform::CiscoIos, as2dept1));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged, "control plane must converge");

    // RR reflection: as2border1 learned 203.0.113.128/26 from as2core1 (reflected from as2dist1)
    let as2b1_bgp = dp.bgp_routes("as2border1", DEFAULT_VRF).expect("as2b1 bgp");
    let p_26: IpPrefix = "203.0.113.128/26".parse().expect("p26");
    let p_25: IpPrefix = "203.0.113.128/25".parse().expect("p25");
    assert!(
        as2b1_bgp.contains_key(&p_26),
        "RR reflected /26 to as2border1"
    );
    assert!(as2b1_bgp.contains_key(&p_25), "aggregate /25 originated");

    // Summary-only: as1border1 received /25 (with LP 350 via expanded _2: community-list) and NOT /26
    let as1b1_bgp = dp.bgp_routes("as1border1", DEFAULT_VRF).expect("as1b1 bgp");
    let agg_route = as1b1_bgp.get(&p_25).expect("as1border1 learned /25");
    assert_eq!(agg_route.local_preference, 350);
    assert!(
        !as1b1_bgp.contains_key(&p_26),
        "summary-only suppressed /26"
    );

    // Reverse direction: as2dept1 learned 203.0.113.0/26 with LP 350 via RR + ACL 105 + expanded _2:
    let dept_bgp = dp.bgp_routes("as2dept1", DEFAULT_VRF).expect("dept bgp");
    let p_as1: IpPrefix = "203.0.113.0/26".parse().expect("p_as1");
    let r_as1 = dept_bgp
        .get(&p_as1)
        .expect("as2dept1 learned 203.0.113.0/26");
    assert_eq!(r_as1.local_preference, 350);

    // End-to-end forwarding across all 5 hops
    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("as1border1", DEFAULT_VRF),
        Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 129)),
            ip_protocol: 1,
            src_port: 0,
            dst_port: 0,
            icmp_type: 8,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        },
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
    // Confederation 64510 containing member AS 65001 (r1, EOS) and member AS 65002 (r2, NX-OS),
    // peering externally with AS 64496 (r3, IOS) which peers with remote-as 64510.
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
    let r3 = "\
hostname r3
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 no shutdown
router bgp 64496
 bgp router-id 192.0.2.3
 neighbor 198.51.100.5 remote-as 64510
";
    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::AristaEos, r1))
        .with_device("r2", parse_device(Platform::CiscoNxos, r2))
        .with_device("r3", parse_device(Platform::CiscoIos, r3));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let p203: IpPrefix = "203.0.113.0/24".parse().expect("p203");
    let r2_route = dp
        .bgp_routes("r2", DEFAULT_VRF)
        .expect("r2 bgp")
        .get(&p203)
        .expect("r2 learned 203.0.113.0/24");
    // Intra-confed eBGP preserves LP & MED and records 65001 in confed_as_path, NOT as_path.
    assert_eq!(r2_route.local_preference, 250);
    assert_eq!(r2_route.med, 42);
    assert_eq!(r2_route.as_path, Vec::<u32>::new());
    assert_eq!(r2_route.confed_as_path, vec![65001]);

    // External export strips confed_as_path and prepends confederation ID 64510.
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
    // r1 (AS 65530 private) --eBGP--> r2 (AS 65002, dynamic listen range + remove-private-as +
    //   local-as 64500 replace-as + default-originate bypassing DENY_ALL) --eBGP--> r3 (AS 65003)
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
    let r3 = "\
hostname r3
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 no shutdown
router bgp 65003
 bgp router-id 192.0.2.3
 neighbor 198.51.100.5 remote-as 64500
 neighbor 198.51.100.5 allowas-in 1
";

    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1))
        .with_device("r2", parse_device(Platform::CiscoIos, r2))
        .with_device("r3", parse_device(Platform::CiscoIos, r3));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let r3_bgp = dp.bgp_routes("r3", DEFAULT_VRF).expect("r3 bgp");
    let p203: IpPrefix = "203.0.113.0/24".parse().expect("p203");
    let p0: IpPrefix = "0.0.0.0/0".parse().expect("default");

    // Dynamic peer r1 -> r2 succeeded, private AS 65530 stripped, local-as 64500 replaced 65002!
    let r203 = r3_bgp.get(&p203).expect("r3 learned 203.0.113.0/24");
    assert_eq!(r203.as_path, vec![64500]);

    // Default-originate delivered 0.0.0.0/0 to r3!
    let r0 = r3_bgp.get(&p0).expect("r3 learned default route");
    assert_eq!(r0.as_path, vec![64500]);
}

#[test]
#[allow(clippy::too_many_lines)]
fn bgp_weight_multipath_relax_backup_routes_and_add_path() {
    // r_dst receives 203.0.113.0/24 from two different ASNs (65001, 65002):
    // - With `maximum-paths 2` + `multipath-relax`, both paths install in RIB ECMP!
    // - `backup_bgp_routes` retains both paths, and with `add-path send/receive`,
    //   r_rr exports BOTH paths to r_client.
    // - On a second test, `weight 500` on peer1 beats higher LP 300 on peer2.
    let p1 = "\
hostname p1
interface Loopback0
 ip address 203.0.113.1/24
interface Ethernet1
 no switchport
 ip address 198.51.100.1/30
router bgp 65001
 router-id 192.0.2.1
 neighbor 198.51.100.2 remote-as 65000
 network 203.0.113.0/24
";
    let p2 = "\
hostname p2
interface Loopback0
 ip address 203.0.113.2/24
interface Ethernet1
 no switchport
 ip address 198.51.100.5/30
router bgp 65002
 router-id 192.0.2.2
 neighbor 198.51.100.6 remote-as 65000
 network 203.0.113.0/24
";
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
    let snap = NetworkSnapshot::new()
        .with_device("p1", parse_device(Platform::AristaEos, p1))
        .with_device("p2", parse_device(Platform::AristaEos, p2))
        .with_device("rr", parse_device(Platform::AristaEos, rr))
        .with_device("client", parse_device(Platform::AristaEos, client));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let p203: IpPrefix = "203.0.113.0/24".parse().expect("p203");
    let rr_mp = dp
        .bgp_multipath_routes("rr", DEFAULT_VRF)
        .expect("rr mp")
        .get(&p203)
        .expect("rr mp 203");
    assert_eq!(rr_mp.len(), 2, "multipath-relax must install 2 ECMP paths");
    let rr_rib_routes = dp
        .vrf_rib("rr", DEFAULT_VRF)
        .expect("rr rib")
        .routes_for_prefix(p203)
        .expect("rr rib 203");
    assert_eq!(rr_rib_routes.len(), 2);

    // Backup routes retained on rr AND both paths exported to client via add-path!
    let rr_backups = dp
        .backup_bgp_routes("rr", DEFAULT_VRF)
        .expect("rr backups")
        .get(&p203)
        .expect("backups");
    assert_eq!(rr_backups.len(), 2);
    let client_backups = dp
        .backup_bgp_routes("client", DEFAULT_VRF)
        .expect("client backups")
        .get(&p203)
        .expect("client received add-path routes");
    assert_eq!(
        client_backups.len(),
        2,
        "add-path send/receive must advertise both paths to client"
    );

    // Now verify `weight` beats higher local-preference!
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
    let snap_w = NetworkSnapshot::new()
        .with_device("p1", parse_device(Platform::AristaEos, p1))
        .with_device("p2", parse_device(Platform::AristaEos, p2))
        .with_device("rr", parse_device(Platform::AristaEos, rr_weight));
    let dp_w = Dataplane::from_snapshot(&snap_w);
    let winner = dp_w
        .bgp_routes("rr", DEFAULT_VRF)
        .expect("rr bgp")
        .get(&p203)
        .expect("winner");
    assert_eq!(winner.weight, 500);
    assert_eq!(winner.peer_ip, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
}

#[test]
fn bgp_distribute_list_routemap_continue_and_track_evaluator_failover() {
    use hier_config_dataplane::TrackEvaluator;

    // 1. TrackEvaluator gating static routes (IP SLA up -> primary 198.51.100.2;
    //    IP SLA down -> floating static backup 198.51.100.6).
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
    let p203: IpPrefix = "203.0.113.0/24".parse().expect("p203");

    let dp_up =
        Dataplane::from_snapshot_with_tracks(&snap, &TrackEvaluator::new().with_override(1, true));
    let r_up = dp_up
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("rib")
        .routes_for_prefix(p203)
        .expect("primary route");
    assert_eq!(r_up[0].admin_distance, 10);

    let dp_down =
        Dataplane::from_snapshot_with_tracks(&snap, &TrackEvaluator::new().with_override(1, false));
    let r_down = dp_down
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("rib")
        .routes_for_prefix(p203)
        .expect("floating backup route");
    assert_eq!(r_down[0].admin_distance, 200);

    // 2. Distribute-list + route-map continue + delete-community + set origin/tag.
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
    let imp = "\
hostname imp
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 no shutdown
router bgp 65002
 bgp router-id 192.0.2.2
 neighbor 198.51.100.1 remote-as 65001
";
    let snap2 = NetworkSnapshot::new()
        .with_device("exp", parse_device(Platform::CiscoIos, exp))
        .with_device("imp", parse_device(Platform::CiscoIos, imp));
    let dp2 = Dataplane::from_snapshot(&snap2);
    assert!(dp2.report().converged);
    let imp_bgp = dp2.bgp_routes("imp", DEFAULT_VRF).expect("imp bgp");
    let p_ok: IpPrefix = "203.0.113.1/32".parse().expect("p_ok");
    let p_blocked: IpPrefix = "192.0.2.1/32".parse().expect("p_blocked");
    let r_ok = imp_bgp
        .get(&p_ok)
        .expect("203.0.113.1/32 permitted via continue");
    assert_eq!(r_ok.origin, hier_config_dataplane::BgpOrigin::Igp);
    assert_eq!(r_ok.tag, Some(4242));
    assert!(r_ok.communities.contains("65001:100"));
    assert!(!r_ok.communities.contains("65001:999"));
    assert!(!imp_bgp.contains_key(&p_blocked));
}

#[test]
fn recursive_multihop_bgp_nexthop_resolution_and_cycle_guard() {
    // r1 learns 203.0.113.0/24 via iBGP with next-hop 192.0.2.3, which resolves recursively
    // across two static hops (192.0.2.3/32 -> 192.0.2.2 -> 198.51.100.2 on Gi0/0).
    // Also verify a cyclic static next-hop (192.0.2.99 <-> 192.0.2.98) rejects unreachable NH.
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
    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1))
        .with_device("r2", parse_device(Platform::CiscoIos, r2));
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let r1_bgp = dp.bgp_routes("r1", DEFAULT_VRF).expect("r1 bgp");
    let p_good: IpPrefix = "203.0.113.0/24".parse().expect("p_good");
    let p_cycle: IpPrefix = "198.18.0.0/24".parse().expect("p_cycle");
    assert!(
        r1_bgp.contains_key(&p_good),
        "2-hop recursive next-hop 192.0.2.3 must resolve"
    );
    assert!(
        !r1_bgp.contains_key(&p_cycle),
        "cyclic recursive next-hop 192.0.2.98 must be rejected"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn conditional_default_originate_junos_policy_chain_and_all_track_kinds() {
    use hier_config_dataplane::TrackEvaluator;

    // 1. Conditional default-originate (both matched & unmatched) + mutation-only default-originate
    //    + distribute-list in + Junos export policy chain!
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
    let l2 = "\
hostname l2
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 no shutdown
router bgp 65003
 bgp router-id 192.0.2.3
 neighbor 198.51.100.5 remote-as 65001
";
    let l3 = "\
hostname l3
interface GigabitEthernet0/0
 ip address 198.51.100.10 255.255.255.252
 no shutdown
router bgp 65004
 bgp router-id 192.0.2.4
 neighbor 198.51.100.9 remote-as 65001
";
    let snap = NetworkSnapshot::new()
        .with_device("orig", parse_device(Platform::CiscoIos, orig))
        .with_device("l1", parse_device(Platform::CiscoIos, l1))
        .with_device("l2", parse_device(Platform::CiscoIos, l2))
        .with_device("l3", parse_device(Platform::CiscoIos, l3));
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    let p0: IpPrefix = "0.0.0.0/0".parse().expect("p0");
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

    // 2. TrackEvaluator covering InterfaceLineProtocol (up & shutdown), IpRouteReachability
    //    (exact match & missing), and IpSlaReachability default_up without override.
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
    assert!(
        rib.routes_for_prefix("192.0.2.10/32".parse().expect("p"))
            .is_some()
    );
    assert!(
        rib.routes_for_prefix("192.0.2.20/32".parse().expect("p"))
            .is_none()
    );
    assert!(
        rib.routes_for_prefix("192.0.2.30/32".parse().expect("p"))
            .is_some()
    );
    assert!(
        rib.routes_for_prefix("192.0.2.40/32".parse().expect("p"))
            .is_none()
    );
    assert!(
        rib.routes_for_prefix("192.0.2.50/32".parse().expect("p"))
            .is_some()
    );
}

// ---------------------------------------------------------------------------
// Upstream Batfish corpus validation tests (`#[ignore]`)
// ---------------------------------------------------------------------------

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
    let peer_ios = "\
hostname peer-ios
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 no shutdown
router bgp 65002
 bgp router-id 192.0.2.2
 maximum-paths 2
 neighbor 198.51.100.1 remote-as 65099
";
    let snap_j = NetworkSnapshot::new()
        .with_device("j-exp", j_dev)
        .with_device("peer-ios", parse_device(Platform::CiscoIos, peer_ios));
    let dp_j = Dataplane::from_snapshot(&snap_j);
    assert!(dp_j.report().converged);
    let p203: IpPrefix = "203.0.113.0/24".parse().expect("p203");
    let learned = dp_j
        .bgp_routes("peer-ios", DEFAULT_VRF)
        .expect("peer bgp")
        .get(&p203)
        .expect("learned via Junos policy chain");
    assert_eq!(learned.med, 77);
    assert_eq!(learned.as_path, vec![65099, 65001]);
}

fn find_upstream_batfish_corpus() -> Option<std::path::PathBuf> {
    use std::path::{Path, PathBuf};
    if let Ok(env_path) = std::env::var("BATFISH_CORPUS_DIR") {
        let p = PathBuf::from(env_path);
        if p.is_dir() {
            return Some(p);
        }
    }
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .ok()?;
    let direct = workspace_root.join(".cache/batfish-corpus");
    if direct.is_dir() {
        return Some(direct);
    }
    let dot_git = workspace_root.join(".git");
    if dot_git.is_file()
        && let Ok(content) = std::fs::read_to_string(&dot_git)
        && let Some(gitdir) = content.trim().strip_prefix("gitdir:").map(str::trim)
    {
        let gitdir_path = PathBuf::from(gitdir);
        if let Some(main_repo) = gitdir_path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            let candidate = main_repo.join(".cache/batfish-corpus");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    None
}

fn load_corpus_config(
    corpus: &std::path::Path,
    rel_path: &str,
    platform: Platform,
) -> NeutralDeviceConfig {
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

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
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
        let base = format!("{res}/dataplane/ibdp/route-reflection/rrrc/configs");
        let snap = NetworkSnapshot::new()
            .with_device(
                "rr",
                load_corpus_config(&corpus, &format!("{base}/rr"), Platform::CiscoIos),
            )
            .with_device(
                "rrcb",
                load_corpus_config(&corpus, &format!("{base}/rrcb"), Platform::CiscoIos),
            )
            .with_device(
                "rrcm",
                load_corpus_config(&corpus, &format!("{base}/rrcm"), Platform::CiscoIos),
            )
            .with_device(
                "nrrcb",
                load_corpus_config(&corpus, &format!("{base}/nrrcb"), Platform::CiscoIos),
            )
            .with_device(
                "nrrcm",
                load_corpus_config(&corpus, &format!("{base}/nrrcm"), Platform::CiscoIos),
            );
        let dp = Dataplane::from_snapshot(&snap);
        assert!(dp.report().converged, "rrrc must converge");
        let rr_bgp = dp.bgp_routes("rr", DEFAULT_VRF).expect("rr bgp");
        assert!(rr_bgp.contains_key(&"4.0.0.0/32".parse::<IpPrefix>().expect("p")));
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
        let snap = NetworkSnapshot::new()
            .with_device("a1", a1)
            .with_device("n2", n2)
            .with_device("x", x);
        let dp = Dataplane::from_snapshot(&snap);
        assert!(
            dp.report().converged,
            "bgp-confederation-arista-nxos must converge"
        );
    }

    // 3. bgp-local-pref-ebgp
    {
        let base = format!("{res}/dataplane/ibdp/bgp-local-pref-ebgp/configs");
        let snap = NetworkSnapshot::new()
            .with_device(
                "r1",
                load_corpus_config(&corpus, &format!("{base}/r1"), Platform::CiscoIos),
            )
            .with_device(
                "r2",
                load_corpus_config(&corpus, &format!("{base}/r2"), Platform::CiscoIos),
            );
        let dp = Dataplane::from_snapshot(&snap);
        assert!(dp.report().converged);
        let r2_route = dp
            .bgp_routes("r2", DEFAULT_VRF)
            .expect("r2 bgp")
            .get(&"100.0.0.0/8".parse::<IpPrefix>().expect("p"))
            .expect("r2 learned 100.0.0.0/8");
        assert_eq!(
            r2_route.local_preference, 100,
            "eBGP resets local-pref to 100"
        );
    }

    // 4. arista-bgp-default-originate
    {
        let base =
            format!("{res}/vendor/arista/grammar/snapshots/arista-bgp-default-originate/configs");
        let snap = NetworkSnapshot::new()
            .with_device(
                "arista-originator",
                load_corpus_config(
                    &corpus,
                    &format!("{base}/arista-originator"),
                    Platform::AristaEos,
                ),
            )
            .with_device(
                "ios-listener",
                load_corpus_config(&corpus, &format!("{base}/ios-listener"), Platform::CiscoIos),
            );
        let dp = Dataplane::from_snapshot(&snap);
        assert!(dp.report().converged);
        let p0: IpPrefix = "0.0.0.0/0".parse().expect("p0");
        let vrf1 = dp.bgp_routes("ios-listener", "VRF1").expect("VRF1 bgp");
        let r_vrf1 = vrf1.get(&p0).expect("VRF1 received default-originate");
        assert!(r_vrf1.communities.contains("111:222"));
        assert!(r_vrf1.communities.contains("333:444"));
        assert_eq!(r_vrf1.as_path, vec![1, 1234]);
        let vrf2 = dp.bgp_routes("ios-listener", "VRF2").expect("VRF2 bgp");
        let r_vrf2 = vrf2.get(&p0).expect("VRF2 received default-originate");
        assert!(
            r_vrf2.communities.is_empty(),
            "send-community not enabled on VRF2"
        );
        assert!(
            dp.bgp_routes("ios-listener", "VRF3")
                .and_then(|m| m.get(&p0))
                .is_none(),
            "UNDEFINED route-map must not originate default"
        );
        assert!(
            dp.bgp_routes("ios-listener", "VRF4")
                .and_then(|m| m.get(&p0))
                .is_some(),
            "VRF4 unconditional default-originate must succeed"
        );
    }

    // 5. arista-bgp-local-as
    {
        let base = format!("{res}/vendor/arista/grammar/snapshots/arista-bgp-local-as/configs");
        let r1 = load_corpus_config(&corpus, &format!("{base}/r1"), Platform::AristaEos);
        let mut r2 = load_corpus_config(&corpus, &format!("{base}/r2"), Platform::AristaEos);
        r2.neutral.routing.bgp_processes[0].redistribute_connected = true;
        let snap = NetworkSnapshot::new()
            .with_device("r1", r1)
            .with_device("r2", r2);
        let dp = Dataplane::from_snapshot(&snap);
        assert!(dp.report().converged);
        let r1_bgp = dp.bgp_routes("r1", DEFAULT_VRF).expect("r1 bgp");
        let r_lo = r1_bgp
            .get(&"2.2.2.2/32".parse::<IpPrefix>().expect("p"))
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
        let base =
            format!("{res}/vendor/arista/grammar/snapshots/arista-bgp-remove-private-as/configs");
        let snap = NetworkSnapshot::new()
            .with_device(
                "r1",
                load_corpus_config(&corpus, &format!("{base}/r1"), Platform::AristaEos),
            )
            .with_device(
                "r2",
                load_corpus_config(&corpus, &format!("{base}/r2"), Platform::AristaEos),
            )
            .with_device(
                "r3",
                load_corpus_config(&corpus, &format!("{base}/r3"), Platform::AristaEos),
            );
        let dp = Dataplane::from_snapshot(&snap);
        assert!(dp.report().converged);
        let r3_route = dp
            .bgp_routes("r3", DEFAULT_VRF)
            .expect("r3 bgp")
            .get(&"1.1.1.1/32".parse::<IpPrefix>().expect("p"))
            .expect("r3 learned 1.1.1.1/32");
        assert_eq!(
            r3_route.as_path,
            vec![2],
            "private AS 65530 must be stripped"
        );
    }

    // 8. bgp-routemap-with-continue
    {
        let base = format!("{res}/grammar/cisco/testrigs/bgp-routemap-with-continue/configs");
        let snap = NetworkSnapshot::new()
            .with_device(
                "exporter",
                load_corpus_config(&corpus, &format!("{base}/exporter"), Platform::CiscoIos),
            )
            .with_device(
                "importer",
                load_corpus_config(&corpus, &format!("{base}/importer"), Platform::CiscoIos),
            );
        let dp = Dataplane::from_snapshot(&snap);
        assert!(dp.report().converged);
        let imp_bgp = dp
            .bgp_routes("importer", DEFAULT_VRF)
            .expect("importer bgp");
        assert!(imp_bgp.contains_key(&"1.1.1.1/32".parse::<IpPrefix>().expect("p32")));
        assert!(!imp_bgp.contains_key(&"1.1.1.2/31".parse::<IpPrefix>().expect("p31")));
    }
}
