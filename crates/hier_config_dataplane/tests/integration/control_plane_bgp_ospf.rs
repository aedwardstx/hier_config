//! Integration tests for dynamic OSPF + eBGP/iBGP control-plane convergence,
//! multi-vendor (Cisco IOS, Arista EOS, Juniper Junos) topologies, `RoutePolicy`
//! steering (local-pref, MED, AS-path prepend, communities, prefix-lists), and
//! bounded oscillation termination.

use std::fmt::Write as _;
use std::path::Path;

use hier_config_codecs::lower_tree;
use hier_config_core::Platform;
use hier_config_dataplane::{
    Dataplane, MAX_CONTROL_PLANE_ITERATIONS, RouteProtocol, TrackEvaluator,
};
use hier_config_ir::{DEFAULT_VRF, NeutralDeviceConfig};
use hier_config_topology::NetworkSnapshot;

use crate::common::{
    assert_trace_hops, bgp_has, bgp_has_vrf, bgp_route, bgp_route_vrf, corpus_dir,
    dataplane_from_configs, dataplane_from_devices, icmp_flow_v4, ios_bgp, ip_pfx, ip4, junos_set,
    parse_device, rib_routes, v4a,
};

fn eos_cfg(host: &str, ifaces: &[(&str, &str, &str)], extra: &str) -> String {
    let mut s = format!("hostname {host}\n");
    for &(name, cidr, opts) in ifaces {
        let _ = writeln!(s, "interface {name}");
        if name.starts_with("Ethernet") {
            s.push_str(" no switchport\n");
        }
        let _ = writeln!(s, " ip address {cidr}");
        s.push_str(opts);
    }
    s.push_str(extra);
    s
}

fn ios_cfg(host: &str, ifaces: &[(&str, &str, &str)], extra: &str) -> String {
    let mut s = format!("hostname {host}\n");
    for &(name, ip_mask, opts) in ifaces {
        let _ = writeln!(s, "interface {name}\n ip address {ip_mask}");
        s.push_str(opts);
    }
    s.push_str(extra);
    s
}

#[test]
fn multi_as_ios_eos_junos_ospf_and_bgp_converges_and_forwards_end_to_end() {
    let r1_cfg = ios_cfg(
        "r1",
        &[
            ("Loopback0", "10.1.0.1 255.255.255.255", ""),
            (
                "GigabitEthernet0/0",
                "10.0.12.1 255.255.255.252",
                " ip ospf cost 10\n no shutdown\n",
            ),
        ],
        "router ospf 1\n router-id 10.1.0.1\n passive-interface Loopback0\n network 10.1.0.1 0.0.0.0 area 1\n network 10.0.12.0 0.0.0.3 area 1\n",
    );
    let r2_cfg = eos_cfg(
        "r2",
        &[
            ("Loopback0", "10.1.0.2/32", ""),
            ("Ethernet1", "10.0.12.2/30", " ip ospf cost 10\n"),
            ("Ethernet2", "10.0.23.1/30", " ip ospf cost 10\n"),
        ],
        concat!(
            "router ospf 1\n router-id 10.1.0.2\n passive-interface Loopback0\n",
            " network 10.1.0.2/32 area 0\n network 10.0.12.0/30 area 1\n network 10.0.23.0/30 area 0\n",
            "router bgp 65001\n router-id 10.1.0.2\n neighbor 10.1.0.3 remote-as 65001\n neighbor 10.1.0.3 update-source Loopback0\n",
        ),
    );
    let r3_ios = ios_cfg(
        "r3",
        &[
            ("Loopback0", "10.1.0.3 255.255.255.255", ""),
            (
                "GigabitEthernet0/0",
                "10.0.23.2 255.255.255.252",
                " ip ospf cost 10\n no shutdown\n",
            ),
            (
                "GigabitEthernet0/1",
                "10.0.34.1 255.255.255.252",
                " no shutdown\n",
            ),
        ],
        concat!(
            "router ospf 1\n router-id 10.1.0.3\n passive-interface Loopback0\n",
            " network 10.1.0.3 0.0.0.0 area 0\n network 10.0.23.0 0.0.0.3 area 0\n",
            "router bgp 65001\n bgp router-id 10.1.0.3\n neighbor 10.1.0.2 remote-as 65001\n",
            " neighbor 10.1.0.2 update-source Loopback0\n neighbor 10.1.0.2 next-hop-self\n",
            " neighbor 10.0.34.2 remote-as 65002\n network 10.1.0.1 255.255.255.255\n",
        ),
    );
    let r4_junos = "set system host-name r4\n\
        set interfaces ge-0/0/0 unit 0 family inet address 10.0.34.2/30\n\
        set interfaces lo0 unit 0 family inet address 198.51.100.1/24\n\
        set routing-options router-id 198.51.100.1\n\
        set routing-options autonomous-system 65002\n\
        set protocols bgp group EBGP type external\n\
        set protocols bgp group EBGP neighbor 10.0.34.1 peer-as 65001\n";
    let mut r4_dev = parse_device(Platform::JuniperJunos, r4_junos);
    r4_dev.neutral.routing.bgp_processes[0].redistribute_connected = true;

    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::CiscoIos, &r1_cfg)),
        ("r2", parse_device(Platform::AristaEos, &r2_cfg)),
        ("r3", parse_device(Platform::CiscoIos, &r3_ios)),
        ("r4", r4_dev),
    ]);
    assert!(dp.report().converged, "{:?}", dp.report());
    assert_eq!(dp.report().non_convergent_nodes, Vec::<String>::new());

    for (node, pfx, proto, ad) in [
        ("r1", "10.1.0.3/32", RouteProtocol::OspfInterArea, 110u8),
        ("r3", "198.51.100.0/24", RouteProtocol::Ebgp, 20),
        ("r2", "198.51.100.0/24", RouteProtocol::Ibgp, 200),
    ] {
        let r = &rib_routes(&dp, node, pfx)[0];
        assert_eq!((r.protocol, r.admin_distance), (proto, ad));
    }

    let r2_bgp_ext = bgp_route(&dp, "r2", "198.51.100.0/24");
    assert_eq!(r2_bgp_ext.as_path, vec![65002]);
    assert_eq!(r2_bgp_ext.next_hop, ip4(10, 1, 0, 3));

    assert_trace_hops(
        &dp,
        "r2",
        icmp_flow_v4(v4a(10, 1, 0, 2), v4a(198, 51, 100, 1)),
        &["r2", "r3", "r4"],
    );
}

#[test]
fn bgp_route_policy_local_pref_med_as_path_and_community_steering() {
    let cust_ios = ios_cfg(
        "r_cust",
        &[
            (
                "GigabitEthernet0/0",
                "10.0.1.1 255.255.255.252",
                " no shutdown\n",
            ),
            (
                "GigabitEthernet0/1",
                "10.0.2.1 255.255.255.252",
                " no shutdown\n",
            ),
        ],
        "ip prefix-list P_203 seq 10 permit 203.0.113.0/24\n\
         ip prefix-list P_198 seq 10 permit 198.18.0.0/24\n\
         ip community-list standard C_PREF permit 65001:100\n\
         route-map FROM_ISP1 permit 10\n match ip address prefix-list P_203\n match community C_PREF\n set local-preference 250\n\
         route-map FROM_ISP1 permit 20\n match ip address prefix-list P_198\n\
         route-map FROM_ISP2 permit 10\n match ip address prefix-list P_203\n set local-preference 150\n\
         route-map FROM_ISP2 permit 20\n match ip address prefix-list P_198\n\
         router bgp 65000\n bgp router-id 10.0.0.1\n\
         \x20neighbor 10.0.1.2 remote-as 65001\n neighbor 10.0.1.2 route-map FROM_ISP1 in\n\
         \x20neighbor 10.0.2.2 remote-as 65002\n neighbor 10.0.2.2 route-map FROM_ISP2 in\n",
    );
    let make_isp = |host, oct, asn, rm_extra| {
        eos_cfg(
            host,
            &[
                ("Ethernet1", &format!("10.0.{oct}.2/30"), ""),
                ("Loopback0", &format!("203.0.113.{oct}/24"), ""),
                ("Loopback1", &format!("198.18.0.{oct}/24"), ""),
            ],
            &format!(
                "route-map TO_CUST permit 10\n{rm_extra}router bgp {asn}\n router-id 10.0.{oct}.2\n\
                 \x20neighbor 10.0.{oct}.1 remote-as 65000\n neighbor 10.0.{oct}.1 route-map TO_CUST out\n\
                 \x20network 203.0.113.0/24\n network 198.18.0.0/24\n"
            ),
        )
    };
    let isp1 = make_isp(
        "r_isp1",
        1,
        65001,
        " set metric 10\n set community 65001:100 additive\n",
    );
    let isp2 = make_isp(
        "r_isp2",
        2,
        65002,
        " set metric 50\n set as-path prepend 65002\n",
    );

    let dp = dataplane_from_devices([
        ("r_cust", parse_device(Platform::CiscoIos, &cust_ios)),
        ("r_isp1", parse_device(Platform::AristaEos, &isp1)),
        ("r_isp2", parse_device(Platform::AristaEos, &isp2)),
    ]);
    assert!(dp.report().converged);

    let r203 = bgp_route(&dp, "r_cust", "203.0.113.0/24");
    assert_eq!(
        (r203.next_hop, r203.local_preference),
        (ip4(10, 0, 1, 2), 250)
    );
    assert!(r203.communities.contains("65001:100"));

    let r198 = bgp_route(&dp, "r_cust", "198.18.0.0/24");
    assert_eq!((r198.next_hop, r198.med), (ip4(10, 0, 1, 2), 10));
    assert_eq!(r198.as_path, vec![65001]);
}

#[test]
fn bgp_bad_gadget_oscillation_hits_iteration_cap_and_reports_non_convergent_nodes() {
    let r0 = eos_cfg(
        "r0",
        &[
            ("Loopback0", "192.0.2.1/24", ""),
            ("Ethernet1", "10.0.1.1/30", ""),
            ("Ethernet2", "10.0.2.1/30", ""),
            ("Ethernet3", "10.0.3.1/30", ""),
        ],
        concat!(
            "router bgp 65000\n router-id 10.0.0.0\n",
            " neighbor 10.0.1.2 remote-as 65001\n neighbor 10.0.2.2 remote-as 65002\n",
            " neighbor 10.0.3.2 remote-as 65003\n network 192.0.2.0/24\n",
        ),
    );
    let mut snap = NetworkSnapshot::new().with_device("r0", parse_device(Platform::AristaEos, &r0));
    for (idx, e2, e3, hi, lo) in [
        (
            1,
            "10.1.12.1/30",
            "10.1.31.2/30",
            ("10.1.12.2", 65002),
            ("10.1.31.1", 65003),
        ),
        (
            2,
            "10.1.12.2/30",
            "10.1.23.1/30",
            ("10.1.23.2", 65003),
            ("10.1.12.1", 65001),
        ),
        (
            3,
            "10.1.23.2/30",
            "10.1.31.1/30",
            ("10.1.31.2", 65001),
            ("10.1.23.1", 65002),
        ),
    ] {
        let ((hi_p, hi_a), (lo_p, lo_a)) = (hi, lo);
        let cfg = eos_cfg(
            &format!("r{idx}"),
            &[
                ("Ethernet1", &format!("10.0.{idx}.2/30"), ""),
                ("Ethernet2", e2, ""),
                ("Ethernet3", e3, ""),
            ],
            &format!(
                "route-map PREF_HIGH permit 10\n set local-preference 200\n\
                 router bgp {}\n router-id 10.0.0.{idx}\n\
                 \x20neighbor 10.0.{idx}.1 remote-as 65000\n\
                 \x20neighbor {hi_p} remote-as {hi_a}\n\
                 \x20neighbor {hi_p} route-map PREF_HIGH in\n\
                 \x20neighbor {lo_p} remote-as {lo_a}\n",
                65000 + idx
            ),
        );
        snap = snap.with_device(format!("r{idx}"), parse_device(Platform::AristaEos, &cfg));
    }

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
fn bgp_ios_peer_group_route_reflector_acl_and_expanded_community_convergence() {
    let edge = |host,
                rid,
                lan: (&str, &str, &str),
                wan: (&str, &str, &str),
                asn,
                acl,
                rm: (&str, &str, &str)| {
        let (lan_iface, lan_addr, net) = lan;
        let (wan_iface, wan_addr, peer_ip) = wan;
        let (out_rm, in_rm, comm) = rm;
        ios_cfg(
            host,
            &[
                ("Loopback0", &format!("{rid} 255.255.255.255"), ""),
                (lan_iface, &format!("{lan_addr} 255.255.255.192"), ""),
                (wan_iface, &format!("{wan_addr} 255.255.255.252"), ""),
            ],
            &format!(
                "router bgp {asn}\n bgp router-id {rid}\n neighbor as2 peer-group\n\
                 \x20neighbor as2 remote-as 65002\n neighbor {peer_ip} peer-group as2\n\
                 \x20address-family ipv4\n  network {net} mask 255.255.255.192\n\
                 \x20 neighbor as2 send-community\n  neighbor as2 route-map {in_rm} in\n\
                 \x20 neighbor as2 route-map {out_rm} out\n  neighbor {peer_ip} activate\n\
                 \x20exit-address-family\n\
                 ip community-list expanded as2_community permit _2:\n\
                 access-list {acl} permit ip host {net} host 255.255.255.192\n\
                 route-map {out_rm} permit 100\n match ip address {acl}\n set metric 50\n set community {comm} additive\n\
                 route-map {in_rm} permit 100\n match community as2_community\n set local-preference 350\n"
            ),
        )
    };
    let as1border1 = edge(
        "as1border1",
        "192.0.2.1",
        ("GigabitEthernet0/0", "203.0.113.1", "203.0.113.0"),
        ("GigabitEthernet1/0", "198.51.100.1", "198.51.100.2"),
        65001,
        101,
        ("as1_to_as2", "as2_to_as1", "1:2"),
    );
    let as2dept1 = edge(
        "as2dept1",
        "192.0.2.5",
        ("GigabitEthernet2/0", "203.0.113.129", "203.0.113.128"),
        ("GigabitEthernet0/0", "198.51.100.14", "198.51.100.13"),
        65003,
        102,
        ("dept_to_as2", "as2_to_dept", "65003:2"),
    );
    let as2border1 = ios_cfg(
        "as2border1",
        &[
            ("Loopback0", "192.0.2.2 255.255.255.255", ""),
            ("GigabitEthernet0/0", "198.51.100.2 255.255.255.252", ""),
            ("GigabitEthernet1/0", "198.51.100.5 255.255.255.252", ""),
        ],
        concat!(
            "router ospf 1\n router-id 192.0.2.2\n redistribute connected subnets\n",
            " network 192.0.2.0 0.0.0.255 area 1\n network 198.51.100.4 0.0.0.3 area 1\n",
            "router bgp 65002\n bgp router-id 192.0.2.2\n neighbor as1 peer-group\n neighbor as1 remote-as 65001\n",
            " neighbor as2 peer-group\n neighbor as2 remote-as 65002\n neighbor 192.0.2.3 peer-group as2\n",
            " neighbor 192.0.2.3 update-source Loopback0\n neighbor 198.51.100.1 peer-group as1\n",
            " address-family ipv4\n  aggregate-address 203.0.113.128 255.255.255.128 summary-only\n",
            "  neighbor as1 send-community\n  neighbor as1 route-map as1_to_as2 in\n",
            "  neighbor as1 route-map as2_to_as1 out\n  neighbor as2 send-community\n",
            "  neighbor 192.0.2.3 activate\n  neighbor 198.51.100.1 activate\n exit-address-family\n",
            "ip community-list expanded as1_community permit _1:\n",
            "ip prefix-list outbound_routes seq 5 permit 203.0.113.128/25 ge 25\n",
            "route-map as2_to_as1 permit 2\n match ip address prefix-list outbound_routes\n set metric 50\n set community 2:1 additive\n",
            "route-map as1_to_as2 permit 100\n match community as1_community\n set local-preference 350\n set community 1:2 additive\n",
        ),
    );
    let as2core1 = ios_cfg(
        "as2core1",
        &[
            ("Loopback0", "192.0.2.3 255.255.255.255", ""),
            ("GigabitEthernet0/0", "198.51.100.6 255.255.255.252", ""),
            ("GigabitEthernet2/0", "198.51.100.9 255.255.255.252", ""),
        ],
        concat!(
            "router ospf 1\n router-id 192.0.2.3\n network 192.0.2.0 0.0.0.255 area 1\n",
            " network 198.51.100.4 0.0.0.3 area 1\n network 198.51.100.8 0.0.0.3 area 1\n",
            "router bgp 65002\n bgp router-id 192.0.2.3\n neighbor as2 peer-group\n neighbor as2 remote-as 65002\n",
            " neighbor 192.0.2.2 peer-group as2\n neighbor 192.0.2.2 update-source Loopback0\n",
            " neighbor 192.0.2.4 peer-group as2\n neighbor 192.0.2.4 update-source Loopback0\n",
            " address-family ipv4\n  neighbor as2 send-community\n  neighbor as2 route-reflector-client\n",
            "  neighbor 192.0.2.2 activate\n  neighbor 192.0.2.4 activate\n exit-address-family\n",
        ),
    );
    let as2dist1 = ios_cfg(
        "as2dist1",
        &[
            ("Loopback0", "192.0.2.4 255.255.255.255", ""),
            ("GigabitEthernet0/0", "198.51.100.10 255.255.255.252", ""),
            ("GigabitEthernet2/0", "198.51.100.13 255.255.255.252", ""),
        ],
        concat!(
            "router ospf 1\n router-id 192.0.2.4\n redistribute connected subnets\n",
            " network 192.0.2.0 0.0.0.255 area 1\n network 198.51.100.8 0.0.0.3 area 1\n",
            "router bgp 65002\n bgp router-id 192.0.2.4\n neighbor as2 peer-group\n neighbor as2 remote-as 65002\n",
            " neighbor dept peer-group\n neighbor dept remote-as 65003\n neighbor 192.0.2.3 peer-group as2\n",
            " neighbor 192.0.2.3 update-source Loopback0\n neighbor 198.51.100.14 peer-group dept\n",
            " address-family ipv4\n  neighbor as2 send-community\n  neighbor dept send-community\n",
            "  neighbor dept route-map dept_to_as2dist in\n  neighbor dept route-map as2dist_to_dept out\n",
            "  neighbor 192.0.2.3 activate\n  neighbor 198.51.100.14 activate\n exit-address-family\n",
            "ip community-list expanded dept_community permit _65003:\n",
            "access-list 105 permit ip host 203.0.113.0 host 255.255.255.192\n",
            "route-map as2dist_to_dept permit 100\n match ip address 105\n set metric 50\n set community 2:65003 additive\n",
            "route-map dept_to_as2dist permit 100\n match community dept_community\n set local-preference 350\n",
        ),
    );

    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("as1border1", as1border1.as_str()),
            ("as2border1", as2border1.as_str()),
            ("as2core1", as2core1.as_str()),
            ("as2dist1", as2dist1.as_str()),
            ("as2dept1", as2dept1.as_str()),
        ],
    );
    assert!(dp.report().converged, "control plane must converge");
    assert!(
        bgp_has(&dp, "as2border1", "203.0.113.128/26"),
        "RR reflected /26 to as2border1"
    );
    assert!(
        bgp_has(&dp, "as2border1", "203.0.113.128/25"),
        "aggregate /25 originated"
    );
    assert_eq!(
        bgp_route(&dp, "as1border1", "203.0.113.128/25").local_preference,
        350
    );
    assert!(
        !bgp_has(&dp, "as1border1", "203.0.113.128/26"),
        "summary-only suppressed /26"
    );
    assert_eq!(
        bgp_route(&dp, "as2dept1", "203.0.113.0/26").local_preference,
        350
    );

    assert_trace_hops(
        &dp,
        "as1border1",
        icmp_flow_v4(v4a(203, 0, 113, 1), v4a(203, 0, 113, 129)),
        &[
            "as1border1",
            "as2border1",
            "as2core1",
            "as2dist1",
            "as2dept1",
        ],
    );
}

#[test]
fn bgp_confederation_preserves_intra_attrs_and_strips_on_external_export() {
    let r1 = eos_cfg(
        "r1",
        &[
            ("Loopback0", "203.0.113.1/24", ""),
            ("Ethernet1", "198.51.100.1/30", ""),
        ],
        "route-map SET_LP permit 10\n set local-preference 250\n set metric 42\n\
         router bgp 65001\n router-id 192.0.2.1\n bgp confederation identifier 64510\n\
         \x20bgp confederation peers 65002\n neighbor 198.51.100.2 remote-as 65002\n\
         \x20neighbor 198.51.100.2 route-map SET_LP out\n network 203.0.113.0/24\n",
    );
    let r2 = "hostname r2\ninterface Ethernet1/1\n no switchport\n ip address 198.51.100.2/30\n no shutdown\n\
        interface Ethernet1/2\n no switchport\n ip address 198.51.100.5/30\n no shutdown\n\
        router bgp 65002\n router-id 192.0.2.2\n confederation identifier 64510\n confederation peers 65001\n\
        \x20neighbor 198.51.100.1\n  remote-as 65001\n  address-family ipv4 unicast\n\
        \x20neighbor 198.51.100.6\n  remote-as 64496\n  address-family ipv4 unicast\n";
    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::AristaEos, &r1)),
        ("r2", parse_device(Platform::CiscoNxos, r2)),
        (
            "r3",
            ios_bgp("r3 64496 192.0.2.3 198.51.100.6->198.51.100.5@64510", ""),
        ),
    ]);
    assert!(dp.report().converged);

    let r2_r = bgp_route(&dp, "r2", "203.0.113.0/24");
    assert_eq!(
        (
            r2_r.local_preference,
            r2_r.med,
            r2_r.as_path.as_slice(),
            r2_r.confed_as_path.as_slice()
        ),
        (250, 42, &[][..], &[65001][..])
    );
    let r3_r = bgp_route(&dp, "r3", "203.0.113.0/24");
    assert_eq!(
        (
            r3_r.local_preference,
            r3_r.as_path.as_slice(),
            r3_r.confed_as_path.as_slice()
        ),
        (100, &[64510][..], &[][..])
    );
}

#[test]
fn bgp_dynamic_listen_range_default_originate_local_as_allowas_in_and_remove_private_as() {
    let r1 = ios_bgp(
        "r1 65530 192.0.2.1 198.51.100.1->198.51.100.2@65002",
        " network 203.0.113.0 mask 255.255.255.0\ninterface Loopback0\n ip address 203.0.113.1 255.255.255.0\n",
    );
    let r2 = ios_cfg(
        "r2",
        &[
            ("GigabitEthernet0/0", "198.51.100.2 255.255.255.252", ""),
            ("GigabitEthernet0/1", "198.51.100.5 255.255.255.252", ""),
        ],
        "route-map DENY_ALL deny 10\nroute-map PERMIT_ALL permit 10\n\
         router bgp 65002\n bgp router-id 192.0.2.2\n bgp listen range 198.51.100.0/30 peer-group DYN_PEERS\n\
         \x20neighbor DYN_PEERS peer-group\n neighbor DYN_PEERS remote-as 65530\n\
         \x20neighbor 198.51.100.6 remote-as 65003\n neighbor 198.51.100.6 local-as 64500 no-prepend replace-as\n\
         \x20neighbor 198.51.100.6 remove-private-as\n neighbor 198.51.100.6 default-originate\n\
         \x20neighbor 198.51.100.6 route-map PERMIT_ALL out\n",
    );
    let dp = dataplane_from_devices([
        ("r1", r1),
        ("r2", parse_device(Platform::CiscoIos, &r2)),
        (
            "r3",
            ios_bgp(
                "r3 65003 192.0.2.3 198.51.100.6->198.51.100.5@64500",
                " neighbor 198.51.100.5 allowas-in 1\n",
            ),
        ),
    ]);
    assert!(dp.report().converged);
    assert_eq!(bgp_route(&dp, "r3", "203.0.113.0/24").as_path, vec![64500]);
    assert_eq!(bgp_route(&dp, "r3", "0.0.0.0/0").as_path, vec![64500]);
}

#[test]
fn bgp_weight_multipath_relax_backup_routes_and_add_path() {
    let make_p = |idx, eth_ip, asn, peer_ip| {
        eos_cfg(
            &format!("p{idx}"),
            &[
                ("Loopback0", &format!("203.0.113.{idx}/24"), ""),
                ("Ethernet1", &format!("{eth_ip}/30"), ""),
            ],
            &format!(
                "router bgp {asn}\n router-id 192.0.2.{idx}\n\
                 \x20neighbor {peer_ip} remote-as 65000\n network 203.0.113.0/24\n"
            ),
        )
    };
    let p1 = make_p(1, "198.51.100.1", 65001, "198.51.100.2");
    let p2 = make_p(2, "198.51.100.5", 65002, "198.51.100.6");
    let rr = eos_cfg(
        "rr",
        &[
            ("Ethernet1", "198.51.100.2/30", ""),
            ("Ethernet2", "198.51.100.6/30", ""),
            ("Ethernet3", "198.51.100.9/30", ""),
        ],
        concat!(
            "router bgp 65000\n router-id 192.0.2.10\n bgp bestpath as-path multipath-relax\n",
            " maximum-paths 2\n neighbor 198.51.100.1 remote-as 65001\n",
            " neighbor 198.51.100.5 remote-as 65002\n neighbor 198.51.100.10 remote-as 65000\n",
            " neighbor 198.51.100.10 route-reflector-client\n neighbor 198.51.100.10 next-hop-self\n",
            " neighbor 198.51.100.10 additional-paths send\n",
        ),
    );
    let client = eos_cfg(
        "client",
        &[("Ethernet1", "198.51.100.10/30", "")],
        "router bgp 65000\n router-id 192.0.2.20\n neighbor 198.51.100.9 remote-as 65000\n neighbor 198.51.100.9 additional-paths receive\n",
    );
    let dp = dataplane_from_configs(
        Platform::AristaEos,
        [
            ("p1", p1.as_str()),
            ("p2", p2.as_str()),
            ("rr", rr.as_str()),
            ("client", client.as_str()),
        ],
    );
    assert!(dp.report().converged);

    let p203 = ip_pfx("203.0.113.0/24");
    assert_eq!(
        dp.bgp_multipath_routes("rr", DEFAULT_VRF).expect("mp")[&p203].len(),
        2
    );
    assert_eq!(rib_routes(&dp, "rr", "203.0.113.0/24").len(), 2);
    assert_eq!(
        dp.backup_bgp_routes("rr", DEFAULT_VRF).expect("bk")[&p203].len(),
        2
    );
    assert_eq!(
        dp.backup_bgp_routes("client", DEFAULT_VRF).expect("bk")[&p203].len(),
        2
    );

    let rr_weight = eos_cfg(
        "rr",
        &[
            ("Ethernet1", "198.51.100.2/30", ""),
            ("Ethernet2", "198.51.100.6/30", ""),
        ],
        concat!(
            "route-map HIGH_LP permit 10\n set local-preference 300\n",
            "router bgp 65000\n router-id 192.0.2.10\n neighbor 198.51.100.1 remote-as 65001\n",
            " neighbor 198.51.100.1 weight 500\n neighbor 198.51.100.5 remote-as 65002\n",
            " neighbor 198.51.100.5 route-map HIGH_LP in\n",
        ),
    );
    let dp_w = dataplane_from_configs(
        Platform::AristaEos,
        [
            ("p1", p1.as_str()),
            ("p2", p2.as_str()),
            ("rr", rr_weight.as_str()),
        ],
    );
    let winner = bgp_route(&dp_w, "rr", "203.0.113.0/24");
    assert_eq!((winner.weight, winner.peer_ip), (500, ip4(198, 51, 100, 1)));
}

#[test]
fn bgp_distribute_list_routemap_continue_and_track_evaluator_failover() {
    let r_track = ios_cfg(
        "r-track",
        &[
            (
                "GigabitEthernet0/0",
                "198.51.100.1 255.255.255.252",
                " no shutdown\n",
            ),
            (
                "GigabitEthernet0/1",
                "198.51.100.5 255.255.255.252",
                " no shutdown\n",
            ),
        ],
        "track 1 ip sla 10 reachability\ntrack 2 interface GigabitEthernet0/0 line-protocol\n\
         ip route 203.0.113.0 255.255.255.0 198.51.100.2 10 track 1\n\
         ip route 203.0.113.0 255.255.255.0 198.51.100.6 200\n",
    );
    let snap = NetworkSnapshot::new().with_device("r1", parse_device(Platform::CiscoIos, &r_track));
    for (up, expected_ad) in [(true, 10u8), (false, 200)] {
        let dp = Dataplane::from_snapshot_with_tracks(
            &snap,
            &TrackEvaluator::new().with_override(1, up),
        );
        assert_eq!(
            rib_routes(&dp, "r1", "203.0.113.0/24")[0].admin_distance,
            expected_ad
        );
    }

    let exp = ios_bgp(
        "exp 65001 192.0.2.1 198.51.100.1->198.51.100.2@65002",
        " neighbor 198.51.100.2 route-map CONT_OUT out\n neighbor 198.51.100.2 distribute-list ONLY_203 out\n\
         \x20redistribute connected\n\
         interface Loopback0\n ip address 203.0.113.1 255.255.255.255\n\
         interface Loopback1\n ip address 192.0.2.1 255.255.255.255\n\
         ip prefix-list ONLY_203 seq 10 permit 203.0.113.1/32\n\
         ip community-list standard DROP_C permit 65001:999\n\
         route-map CONT_OUT permit 10\n match ip address prefix-list ONLY_203\n set community 65001:100 65001:999 additive\n continue 30\n\
         route-map CONT_OUT deny 20\n\
         route-map CONT_OUT permit 30\n set comm-list DROP_C delete\n set origin igp\n set tag 4242\n",
    );
    let dp2 = dataplane_from_devices([
        ("exp", exp),
        (
            "imp",
            ios_bgp("imp 65002 192.0.2.2 198.51.100.2->198.51.100.1@65001", ""),
        ),
    ]);
    assert!(dp2.report().converged);
    let r_ok = bgp_route(&dp2, "imp", "203.0.113.1/32");
    assert_eq!(
        (r_ok.origin, r_ok.tag),
        (hier_config_dataplane::BgpOrigin::Igp, Some(4242))
    );
    assert!(r_ok.communities.contains("65001:100") && !r_ok.communities.contains("65001:999"));
    assert!(!bgp_has(&dp2, "imp", "192.0.2.1/32"));
}

#[test]
fn recursive_multihop_bgp_nexthop_resolution_and_cycle_guard() {
    let r1_ex = concat!(
        "ip route 192.0.2.2 255.255.255.255 198.51.100.2\n",
        "ip route 192.0.2.3 255.255.255.255 192.0.2.2\n",
        "ip route 192.0.2.98 255.255.255.255 192.0.2.99\n",
        "ip route 192.0.2.99 255.255.255.255 192.0.2.98\n",
    );
    let r2_ex = concat!(
        " neighbor 198.51.100.1 route-map NH_TEST out\n",
        " network 203.0.113.0 mask 255.255.255.0\n network 198.18.0.0 mask 255.255.255.0\n",
        "interface Loopback0\n ip address 203.0.113.1 255.255.255.0\n",
        "interface Loopback1\n ip address 198.18.0.1 255.255.255.0\n",
        "ip prefix-list P_GOOD seq 10 permit 203.0.113.0/24\n",
        "ip prefix-list P_CYCLE seq 10 permit 198.18.0.0/24\n",
        "route-map NH_TEST permit 10\n match ip address prefix-list P_GOOD\n set ip next-hop 192.0.2.3\n",
        "route-map NH_TEST permit 20\n match ip address prefix-list P_CYCLE\n set ip next-hop 192.0.2.98\n",
    );
    let dp = dataplane_from_devices([
        (
            "r1",
            ios_bgp("r1 65001 192.0.2.1 198.51.100.1->198.51.100.2@65001", r1_ex),
        ),
        (
            "r2",
            ios_bgp("r2 65001 192.0.2.2 198.51.100.2->198.51.100.1@65001", r2_ex),
        ),
    ]);
    assert!(dp.report().converged);
    assert!(bgp_has(&dp, "r1", "203.0.113.0/24") && !bgp_has(&dp, "r1", "198.18.0.0/24"));
}

#[test]
fn conditional_default_originate_junos_policy_chain_and_all_track_kinds() {
    let orig = ios_cfg(
        "orig",
        &[
            ("Loopback0", "192.0.2.1 255.255.255.255", ""),
            (
                "GigabitEthernet0/0",
                "198.51.100.1 255.255.255.252",
                " no shutdown\n",
            ),
            (
                "GigabitEthernet0/1",
                "198.51.100.5 255.255.255.252",
                " no shutdown\n",
            ),
            (
                "GigabitEthernet0/2",
                "198.51.100.9 255.255.255.252",
                " no shutdown\n",
            ),
        ],
        "ip route 203.0.113.10 255.255.255.255 Null0\n\
         ip prefix-list P_PRESENT seq 10 permit 203.0.113.10/32\n\
         ip prefix-list P_MISSING seq 10 permit 203.0.113.99/32\n\
         route-map RM_COND_OK permit 10\n match ip address prefix-list P_PRESENT\n\
         route-map RM_COND_MISS permit 10\n match ip address prefix-list P_MISSING\n\
         route-map RM_SET_DEF permit 10\n set community 65001:777 additive\n set as-path prepend 65099\n\
         router bgp 65001\n bgp router-id 192.0.2.1\n\
         \x20neighbor 198.51.100.2 remote-as 65002\n neighbor 198.51.100.2 default-originate route-map RM_COND_OK\n\
         \x20neighbor 198.51.100.6 remote-as 65003\n neighbor 198.51.100.6 default-originate route-map RM_COND_MISS\n\
         \x20neighbor 198.51.100.10 remote-as 65004\n neighbor 198.51.100.10 default-originate route-map RM_SET_DEF\n\
         \x20neighbor 198.51.100.10 send-community\n",
    );
    let l1 = ios_bgp(
        "l1 65002 192.0.2.2 198.51.100.2->198.51.100.1@65001",
        " neighbor 198.51.100.1 distribute-list ALLOW_DEF in\nip prefix-list ALLOW_DEF seq 10 permit 0.0.0.0/0\n",
    );
    let dp = dataplane_from_devices([
        ("orig", parse_device(Platform::CiscoIos, &orig)),
        ("l1", l1),
        (
            "l2",
            ios_bgp("l2 65003 192.0.2.3 198.51.100.6->198.51.100.5@65001", ""),
        ),
        (
            "l3",
            ios_bgp("l3 65004 192.0.2.4 198.51.100.10->198.51.100.9@65001", ""),
        ),
    ]);
    assert!(dp.report().converged);
    assert!(bgp_has(&dp, "l1", "0.0.0.0/0") && !bgp_has(&dp, "l2", "0.0.0.0/0"));
    let l3_def = bgp_route(&dp, "l3", "0.0.0.0/0");
    assert!(l3_def.communities.contains("65001:777") && l3_def.as_path == vec![65001, 65099]);

    let track_cfg = ios_cfg(
        "r-tracks",
        &[
            (
                "GigabitEthernet0/0",
                "198.51.100.1 255.255.255.252",
                " no shutdown\n",
            ),
            (
                "GigabitEthernet0/1",
                "198.51.100.5 255.255.255.252",
                " shutdown\n",
            ),
        ],
        "track 1 interface GigabitEthernet0/0 line-protocol\ntrack 2 interface GigabitEthernet0/1 line-protocol\n\
         track 3 ip route 198.51.100.0 255.255.255.252 reachability\ntrack 4 ip route 203.0.113.0 255.255.255.0 reachability\n\
         track 5 ip sla 100 reachability\n\
         ip route 192.0.2.10 255.255.255.255 198.51.100.2 track 1\nip route 192.0.2.20 255.255.255.255 198.51.100.2 track 2\n\
         ip route 192.0.2.30 255.255.255.255 198.51.100.2 track 3\nip route 192.0.2.40 255.255.255.255 198.51.100.2 track 4\n\
         ip route 192.0.2.50 255.255.255.255 198.51.100.2 track 5\n",
    );
    let t_dev = parse_device(Platform::CiscoIos, &track_cfg);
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
    let j_exp = format!(
        "set system host-name j-exp\n{}{}{}{}",
        junos_set(
            "interfaces",
            "ge-0/0/0 unit 0 family inet address 198.51.100.1/30; lo0 unit 0 family inet address 203.0.113.1/24"
        ),
        junos_set(
            "routing-options",
            "router-id 192.0.2.1; autonomous-system 65001"
        ),
        junos_set(
            "policy-options",
            "prefix-list PL_NONE 198.18.0.0/24; prefix-list PL_OK 203.0.113.0/24; policy-statement P_FIRST term t1 from prefix-list PL_NONE; policy-statement P_FIRST term t1 then accept; policy-statement P_SECOND term t1 from prefix-list PL_OK; policy-statement P_SECOND term t1 then metric 77; policy-statement P_SECOND term t1 then accept"
        ),
        junos_set(
            "protocols bgp group EBGP",
            "type external; export P_FIRST; export P_SECOND; neighbor 198.51.100.2 peer-as 65002; neighbor 198.51.100.2 local-as 65099"
        ),
    );
    let mut j_dev = parse_device(Platform::JuniperJunos, &j_exp);
    j_dev.neutral.routing.bgp_processes[0].redistribute_connected = true;
    let peer = ios_bgp(
        "peer-ios 65002 192.0.2.2 198.51.100.2->198.51.100.1@65099",
        " maximum-paths 2\n",
    );
    let dp_j = dataplane_from_devices([("j-exp", j_dev), ("peer-ios", peer)]);
    assert!(dp_j.report().converged);
    let learned = bgp_route(&dp_j, "peer-ios", "203.0.113.0/24");
    assert_eq!(learned.med, 77);
    assert_eq!(learned.as_path, vec![65099, 65001]);
}

// Upstream Batfish corpus validation tests (`#[ignore]`)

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
    let Some(corpus) = corpus_dir("upstream_batfish_bgp_and_rpl_testrigs", "") else {
        return;
    };
    let res = "projects/batfish/src/test/resources/org/batfish";
    let rig = |rel: &str, devs: &[(&str, Platform)]| {
        let dp = corpus_dp(&corpus, &format!("{res}/{rel}/configs"), devs);
        assert!(dp.report().converged, "{rel} must converge");
        dp
    };
    let load = |rel: &str, name: &str, p| {
        load_corpus_config(&corpus, &format!("{res}/{rel}/configs/{name}"), p)
    };
    let (ios, eos, nx) = (Platform::CiscoIos, Platform::AristaEos, Platform::CiscoNxos);

    let dp_rr = rig(
        "dataplane/ibdp/route-reflection/rrrc",
        &[
            ("rr", ios),
            ("rrcb", ios),
            ("rrcm", ios),
            ("nrrcb", ios),
            ("nrrcm", ios),
        ],
    );
    assert!(bgp_has(&dp_rr, "rr", "4.0.0.0/32"));

    let c_rel = "dataplane/ibdp/bgp-confederation-arista-nxos";
    let (a1, n2, x) = (
        load(c_rel, "a1", eos),
        load(c_rel, "n2", nx),
        load(c_rel, "x", ios),
    );
    assert_eq!(
        a1.neutral.routing.bgp_processes[0].confederation_id,
        Some(64510)
    );
    assert_eq!(
        n2.neutral.routing.bgp_processes[0].confederation_id,
        Some(64510)
    );
    assert!(
        dataplane_from_devices([("a1", a1), ("n2", n2), ("x", x)])
            .report()
            .converged
    );

    let dp_lp = rig(
        "dataplane/ibdp/bgp-local-pref-ebgp",
        &[("r1", ios), ("r2", ios)],
    );
    assert_eq!(bgp_route(&dp_lp, "r2", "100.0.0.0/8").local_preference, 100);

    let dp_def = rig(
        "vendor/arista/grammar/snapshots/arista-bgp-default-originate",
        &[("arista-originator", eos), ("ios-listener", ios)],
    );
    let r_vrf1 = bgp_route_vrf(&dp_def, "ios-listener", "VRF1", "0.0.0.0/0");
    assert!(r_vrf1.communities.contains("111:222") && r_vrf1.communities.contains("333:444"));
    assert_eq!(r_vrf1.as_path, vec![1, 1234]);
    assert!(
        bgp_route_vrf(&dp_def, "ios-listener", "VRF2", "0.0.0.0/0")
            .communities
            .is_empty()
    );
    assert!(!bgp_has_vrf(&dp_def, "ios-listener", "VRF3", "0.0.0.0/0"));
    assert!(bgp_has_vrf(&dp_def, "ios-listener", "VRF4", "0.0.0.0/0"));

    let la_rel = "vendor/arista/grammar/snapshots/arista-bgp-local-as";
    let (r1, mut r2) = (load(la_rel, "r1", eos), load(la_rel, "r2", eos));
    r2.neutral.routing.bgp_processes[0].redistribute_connected = true;
    let dp_local_as = dataplane_from_devices([("r1", r1), ("r2", r2)]);
    assert!(dp_local_as.report().converged);
    assert_eq!(bgp_route(&dp_local_as, "r1", "2.2.2.2/32").as_path, vec![2]);

    let mp_rel = "vendor/arista/grammar/snapshots/arista-bgp-multipath-relax";
    assert!(
        !load(mp_rel, "arista_disabled", eos)
            .neutral
            .routing
            .bgp_processes[0]
            .multipath_relax
    );
    assert_eq!(
        load(mp_rel, "arista_enabled", eos)
            .neutral
            .routing
            .bgp_processes[0]
            .local_as,
        1
    );

    let dp_rpa = rig(
        "vendor/arista/grammar/snapshots/arista-bgp-remove-private-as",
        &[("r1", eos), ("r2", eos), ("r3", eos)],
    );
    assert_eq!(bgp_route(&dp_rpa, "r3", "1.1.1.1/32").as_path, vec![2]);

    let dp_cont = rig(
        "grammar/cisco/testrigs/bgp-routemap-with-continue",
        &[("exporter", ios), ("importer", ios)],
    );
    assert!(
        bgp_has(&dp_cont, "importer", "1.1.1.1/32") && !bgp_has(&dp_cont, "importer", "1.1.1.2/31")
    );
}
