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
    r4_dev.model.bgp_processes[0].redistribute_connected = true;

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
