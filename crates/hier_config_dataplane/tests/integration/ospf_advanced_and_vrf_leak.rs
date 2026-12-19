//! Integration tests for OSPF advanced semantics (stub/totally-stubby/NSSA/totally-NSSA,
//! E1 vs E2 preference & forwarder-cost tie-breaker, `default-information originate`,
//! `max-metric router-lsa`, `/32` loopback vs `point-to-point`, redistribution route-maps)
//! and cross-VRF route leaking (automatic BGP Route-Target leaking, Junos `rib-groups`,
//! cross-VRF FIB/traceroute resolution), plus `#[ignore]` upstream Batfish corpus tests.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use hier_config_codecs::ospf_vrf_codecs::{junos_rib_name_to_vrf, vrf_to_junos_rib_name};
use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, OSPF_ADMIN_DISTANCE, RibNextHop, RouteProtocol,
    StartLocation, TcpFlags, TracerouteEngine,
};
use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, NeutralDeviceConfig, OspfAdvancedConfig, OspfArea, OspfAreaType,
    OspfNetworkType, OspfRedistributeSource, RenderMode, RibGroup, VrfLeakMechanism,
};
use hier_config_topology::NetworkSnapshot;

fn parse_device(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

const fn icmp_flow(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

fn find_upstream_batfish_corpus() -> Option<PathBuf> {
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
        && let Ok(content) = fs::read_to_string(&dot_git)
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

fn load_ios_config_file(path: &Path) -> NeutralDeviceConfig {
    let raw = fs::read_to_string(path).expect("read upstream IOS config");
    parse_device(Platform::CiscoIos, &raw)
}

#[test]
#[allow(clippy::too_many_lines)]
fn ospf_stub_and_totally_stubby_filtering_and_abr_default_origination() {
    let r_core = "\
hostname r_core
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.1
 network 192.0.2.1 0.0.0.0 area 0
 network 198.51.100.0 0.0.0.3 area 0
 redistribute static subnets
ip route 203.0.113.0 255.255.255.0 Null0
";

    let r_stub = "\
hostname r_stub
interface Loopback0
 ip address 192.0.2.3 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.3
 network 192.0.2.3 0.0.0.0 area 1
 network 198.51.100.4 0.0.0.3 area 1
 area 1 stub
";

    // Case 1: Regular Stub area (blocks Type-5 external, allows Type-3 inter-area, injects 0.0.0.0/0).
    let r_abr_stub = "\
hostname r_abr
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ip ospf cost 10
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.2
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 1
 area 1 stub
";

    let snap_stub = NetworkSnapshot::new()
        .with_device("r_core", parse_device(Platform::CiscoIos, r_core))
        .with_device("r_abr", parse_device(Platform::CiscoIos, r_abr_stub))
        .with_device("r_stub", parse_device(Platform::CiscoIos, r_stub));

    let dp_stub = Dataplane::from_snapshot(&snap_stub);
    assert!(dp_stub.report().converged);

    let stub_rib = dp_stub.vrf_rib("r_stub", DEFAULT_VRF).expect("r_stub rib");
    let ext_pfx: IpPrefix = "203.0.113.0/24".parse().expect("prefix");
    let core_lo: IpPrefix = "192.0.2.1/32".parse().expect("prefix");
    let default_pfx: IpPrefix = "0.0.0.0/0".parse().expect("prefix");

    // External Type-5 is blocked from Stub area.
    assert!(stub_rib.routes_for_prefix(ext_pfx).is_none());
    // Inter-area Type-3 summary IS allowed in regular Stub area.
    let inter = stub_rib
        .routes_for_prefix(core_lo)
        .expect("inter-area summary allowed in stub");
    assert_eq!(inter[0].protocol, RouteProtocol::OspfInterArea);
    // ABR automatically originates Type-3 default route into Stub area.
    let def = stub_rib
        .routes_for_prefix(default_pfx)
        .expect("ABR default route in stub");
    assert_eq!(def[0].protocol, RouteProtocol::OspfInterArea);

    // Case 2: Totally Stubby area (`area 1 stub no-summary`) blocks Type-3 summaries too!
    let r_abr_totally_stubby = r_abr_stub.replace("area 1 stub", "area 1 stub no-summary");
    let snap_ts = NetworkSnapshot::new()
        .with_device("r_core", parse_device(Platform::CiscoIos, r_core))
        .with_device(
            "r_abr",
            parse_device(Platform::CiscoIos, &r_abr_totally_stubby),
        )
        .with_device("r_stub", parse_device(Platform::CiscoIos, r_stub));

    let dp_ts = Dataplane::from_snapshot(&snap_ts);
    assert!(dp_ts.report().converged);
    let ts_rib = dp_ts.vrf_rib("r_stub", DEFAULT_VRF).expect("r_stub rib");
    assert!(ts_rib.routes_for_prefix(ext_pfx).is_none());
    assert!(ts_rib.routes_for_prefix(core_lo).is_none());
    let ts_def = ts_rib
        .routes_for_prefix(default_pfx)
        .expect("ABR default route in totally stubby");
    assert_eq!(ts_def[0].protocol, RouteProtocol::OspfInterArea);

    // Traceroute from r_stub -> r_core loopback succeeds via ABR default route!
    let traces = TracerouteEngine::new(&dp_ts).trace(
        &StartLocation::node_vrf("r_stub", DEFAULT_VRF),
        icmp_flow(Ipv4Addr::new(192, 0, 2, 3), Ipv4Addr::new(192, 0, 2, 1)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
}

#[test]
#[allow(clippy::too_many_lines)]
fn ospf_nssa_type7_to_type5_translation_totally_nssa_and_no_redistribution() {
    let r_core = "\
hostname r_core
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
router ospf 1
 router-id 192.0.2.1
 network 192.0.2.1 0.0.0.0 area 0
 network 198.51.100.0 0.0.0.3 area 0
 redistribute static subnets
ip route 198.51.100.128 255.255.255.128 Null0
";

    let r_abr = "\
hostname r_abr
interface Loopback1
 ip address 192.0.2.2 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
router ospf 1
 router-id 192.0.2.2
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 1
 area 1 nssa no-redistribution no-summary
 redistribute connected subnets
";

    let r_nssa = "\
hostname r_nssa
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
router ospf 1
 router-id 192.0.2.3
 network 198.51.100.4 0.0.0.3 area 1
 area 1 nssa
 redistribute static subnets
ip route 203.0.113.0 255.255.255.0 Null0
";

    let snap = NetworkSnapshot::new()
        .with_device("r_core", parse_device(Platform::CiscoIos, r_core))
        .with_device("r_abr", parse_device(Platform::CiscoIos, r_abr))
        .with_device("r_nssa", parse_device(Platform::CiscoIos, r_nssa));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    // r_core (Area 0) learns r_nssa's Type-7 route 203.0.113.0/24 translated to Type-5!
    let nssa_ext: IpPrefix = "203.0.113.0/24".parse().expect("prefix");
    let core_rib = dp.vrf_rib("r_core", DEFAULT_VRF).expect("r_core rib");
    let core_ext = core_rib
        .routes_for_prefix(nssa_ext)
        .expect("Type-7 translated to Type-5 in Area 0");
    assert_eq!(core_ext[0].protocol, RouteProtocol::OspfE2);

    // r_core also learns r_abr's redistributed connected Loopback1 (192.0.2.2/32) in Area 0.
    let abr_lo: IpPrefix = "192.0.2.2/32".parse().expect("prefix");
    assert!(core_rib.routes_for_prefix(abr_lo).is_some());

    // r_nssa (Totally NSSA + ABR no-redistribution):
    // - does NOT receive r_core's Type-5 external (198.51.100.128/25)
    // - does NOT receive r_core's Type-3 summary (192.0.2.1/32)
    // - does NOT receive r_abr's redistributed connected Loopback1 (no-redistribution!)
    // - DOES receive ABR's Type-3 default route 0.0.0.0/0
    let nssa_rib = dp.vrf_rib("r_nssa", DEFAULT_VRF).expect("r_nssa rib");
    assert!(
        nssa_rib
            .routes_for_prefix("198.51.100.128/25".parse().expect("prefix"))
            .is_none()
    );
    assert!(
        nssa_rib
            .routes_for_prefix("192.0.2.1/32".parse().expect("prefix"))
            .is_none()
    );
    assert!(nssa_rib.routes_for_prefix(abr_lo).is_none());
    let nssa_def = nssa_rib
        .routes_for_prefix("0.0.0.0/0".parse().expect("prefix"))
        .expect("Totally NSSA ABR default");
    assert_eq!(nssa_def[0].protocol, RouteProtocol::OspfInterArea);
}

#[test]
fn ospf_e1_preferred_over_e2_and_e2_forwarder_cost_tie_breaker() {
    // r1 connects to asbr1 (cost 10) and asbr2 (cost 30).
    // - 203.0.113.0/24: asbr1 advertises E1 metric 50 (total 60), asbr2 advertises E2 metric 5.
    //   RFC 2328: E1 ALWAYS wins over E2!
    // - 192.0.2.128/25: both asbr1 and asbr2 advertise E2 metric 20.
    //   RFC 2328: E2 tie breaks by lowest internal cost to forwarder -> asbr1 (cost 10 < 30)!
    let r1 = "\
hostname r1
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip ospf cost 10
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 ip ospf cost 30
router ospf 1
 router-id 192.0.2.1
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 0
";

    let asbr1 = "\
hostname asbr1
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ip ospf cost 10
ip prefix-list P_E1 seq 10 permit 203.0.113.0/24
ip prefix-list P_E2 seq 10 permit 192.0.2.128/25
route-map RM_STATIC permit 10
 match ip address prefix-list P_E1
 set metric 50
route-map RM_STATIC permit 20
 match ip address prefix-list P_E2
 set metric 20
router ospf 1
 router-id 192.0.2.2
 network 198.51.100.0 0.0.0.3 area 0
 redistribute static subnets metric-type 1 route-map RM_STATIC
ip route 203.0.113.0 255.255.255.0 Null0
ip route 192.0.2.128 255.255.255.128 Null0
";

    let asbr2 = "\
hostname asbr2
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 ip ospf cost 30
router ospf 1
 router-id 192.0.2.3
 network 198.51.100.4 0.0.0.3 area 0
 redistribute static subnets metric 5 metric-type 2
ip route 203.0.113.0 255.255.255.0 Null0
";

    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1))
        .with_device("asbr1", parse_device(Platform::CiscoIos, asbr1))
        .with_device("asbr2", parse_device(Platform::CiscoIos, asbr2));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    let p_e1: IpPrefix = "203.0.113.0/24".parse().expect("prefix");
    let win_e1 = r1_rib.routes_for_prefix(p_e1).expect("E1 route");
    assert_eq!(win_e1.len(), 1);
    assert_eq!(win_e1[0].protocol, RouteProtocol::OspfE1);
    assert_eq!(win_e1[0].admin_distance, OSPF_ADMIN_DISTANCE);
    assert_eq!(win_e1[0].metric, 60); // 50 + 10

    // Now test E2 tie-breaker with both ASBRs using metric 20 E2.
    let asbr1_e2 = "\
hostname asbr1
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.2
 network 198.51.100.0 0.0.0.3 area 0
 redistribute static subnets metric 20 metric-type 2
ip route 203.0.113.0 255.255.255.0 Null0
";
    let asbr2_e2 = "\
hostname asbr2
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 ip ospf cost 30
router ospf 1
 router-id 192.0.2.3
 network 198.51.100.4 0.0.0.3 area 0
 redistribute static subnets metric 20 metric-type 2
ip route 203.0.113.0 255.255.255.0 Null0
";
    let snap_e2 = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1))
        .with_device("asbr1", parse_device(Platform::CiscoIos, asbr1_e2))
        .with_device("asbr2", parse_device(Platform::CiscoIos, asbr2_e2));
    let dp_e2 = Dataplane::from_snapshot(&snap_e2);
    let r1_e2 = dp_e2
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1 rib")
        .routes_for_prefix(p_e1)
        .expect("E2 route");
    assert_eq!(r1_e2.len(), 1);
    assert_eq!(r1_e2[0].protocol, RouteProtocol::OspfE2);
    assert_eq!(r1_e2[0].metric, 20);
    assert_eq!(
        r1_e2[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/0".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        }
    );
}

#[test]
fn ospf_default_originate_max_metric_and_loopback_network_types() {
    // Diamond topology:
    //   r1 --(cost 5)-- r2 (max-metric router-lsa) --(cost 5)-- r4
    //   r1 --(cost 20)-- r3 --(cost 20)-- r4
    // r4 has:
    //   - Loopback0 192.0.2.4/24 (default Loopback -> advertised as /32!)
    //   - Loopback1 203.0.113.1/24 with `ip ospf network point-to-point` (advertised as /24!)
    //   - `default-information originate always metric 15 metric-type 1`
    let r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 198.51.100.1/30
 ip ospf cost 5
interface Ethernet2
 no switchport
 ip address 198.51.100.5/30
 ip ospf cost 20
router ospf 1
 router-id 192.0.2.1
 network 198.51.100.0/30 area 0
 network 198.51.100.4/30 area 0
";

    let r2 = "\
hostname r2
interface Ethernet1
 no switchport
 ip address 198.51.100.2/30
 ip ospf cost 5
interface Ethernet2
 no switchport
 ip address 198.51.100.9/30
 ip ospf cost 5
router ospf 1
 router-id 192.0.2.2
 max-metric router-lsa
 network 198.51.100.0/30 area 0
 network 198.51.100.8/30 area 0
";

    let r3 = "\
hostname r3
interface Ethernet1
 no switchport
 ip address 198.51.100.6/30
 ip ospf cost 20
interface Ethernet2
 no switchport
 ip address 198.51.100.13/30
 ip ospf cost 20
router ospf 1
 router-id 192.0.2.3
 network 198.51.100.4/30 area 0
 network 198.51.100.12/30 area 0
";

    let r4 = "\
hostname r4
interface Loopback0
 ip address 192.0.2.4/24
interface Loopback1
 ip address 203.0.113.1/24
 ip ospf network point-to-point
interface Ethernet1
 no switchport
 ip address 198.51.100.10/30
 ip ospf cost 5
interface Ethernet2
 no switchport
 ip address 198.51.100.14/30
 ip ospf cost 20
router ospf 1
 router-id 192.0.2.4
 default-information originate always metric 15 metric-type 1
 network 192.0.2.0/24 area 0
 network 203.0.113.0/24 area 0
 network 198.51.100.8/30 area 0
 network 198.51.100.12/30 area 0
";

    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::AristaEos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
        .with_device("r3", parse_device(Platform::AristaEos, r3))
        .with_device("r4", parse_device(Platform::AristaEos, r4));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");

    // Loopback0 (default Loopback network type) is advertised as /32, NOT /24!
    let lo0_32: IpPrefix = "192.0.2.4/32".parse().expect("prefix");
    let lo0_24: IpPrefix = "192.0.2.0/24".parse().expect("prefix");
    let r1_to_lo0 = r1_rib
        .routes_for_prefix(lo0_32)
        .expect("Loopback0 advertised as /32");
    assert!(r1_rib.routes_for_prefix(lo0_24).is_none());
    // Because r2 has `max-metric router-lsa`, r1 routes via r3 (Ethernet2, 198.51.100.6)!
    assert_eq!(
        r1_to_lo0[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "Ethernet2".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6)),
        }
    );

    // Loopback1 (`ip ospf network point-to-point`) is advertised as full /24!
    let lo1_24: IpPrefix = "203.0.113.0/24".parse().expect("prefix");
    assert!(r1_rib.routes_for_prefix(lo1_24).is_some());

    // `default-information originate always metric 15 metric-type 1` arrives as OspfE1 via r3!
    let def_pfx: IpPrefix = "0.0.0.0/0".parse().expect("prefix");
    let r1_def = r1_rib
        .routes_for_prefix(def_pfx)
        .expect("default-information originate always");
    assert_eq!(r1_def[0].protocol, RouteProtocol::OspfE1);
    assert_eq!(r1_def[0].metric, 55); // 15 + 20 + 20
}

#[test]
fn bgp_rt_vrf_leaking_with_route_map_and_cross_vrf_traceroute() {
    let pe1 = "\
hostname pe1
vrf definition VRF_A
 rd 65001:1
 route-target export 65001:100
 route-target import 65001:200
 import map ALLOW_B
vrf definition VRF_B
 rd 65001:2
 route-target export 65001:200
 route-target import 65001:100
ip prefix-list PL_B seq 10 permit 198.51.100.0/24 le 30
route-map ALLOW_B permit 10
 match ip address prefix-list PL_B
interface GigabitEthernet0/0
 vrf forwarding VRF_A
 ip address 192.0.2.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 vrf forwarding VRF_B
 ip address 198.51.100.1 255.255.255.252
 no shutdown
interface Loopback20
 vrf forwarding VRF_B
 ip address 203.0.113.1 255.255.255.0
";

    let ce_a = "\
hostname ce_a
vrf definition VRF_A
interface GigabitEthernet0/0
 vrf forwarding VRF_A
 ip address 192.0.2.2 255.255.255.252
 no shutdown
ip route vrf VRF_A 0.0.0.0 0.0.0.0 192.0.2.1
";

    let ce_b = "\
hostname ce_b
vrf definition VRF_B
interface GigabitEthernet0/0
 vrf forwarding VRF_B
 ip address 198.51.100.2 255.255.255.252
 no shutdown
ip route vrf VRF_B 0.0.0.0 0.0.0.0 198.51.100.1
";

    let snap = NetworkSnapshot::new()
        .with_device("pe1", parse_device(Platform::CiscoIos, pe1))
        .with_device("ce_a", parse_device(Platform::CiscoIos, ce_a))
        .with_device("ce_b", parse_device(Platform::CiscoIos, ce_b));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    // VRF_A imported 198.51.100.0/30 from VRF_B (permitted by ALLOW_B), but NOT 203.0.113.0/24!
    let vrf_a_rib = dp.vrf_rib("pe1", "VRF_A").expect("VRF_A rib");
    let b_net: IpPrefix = "198.51.100.0/30".parse().expect("prefix");
    let blocked_net: IpPrefix = "203.0.113.0/24".parse().expect("prefix");
    let leaked = vrf_a_rib
        .routes_for_prefix(b_net)
        .expect("198.51.100.0/30 leaked into VRF_A");
    assert_eq!(
        leaked[0].next_hop,
        RibNextHop::NextVrf {
            vrf: "VRF_B".to_string()
        }
    );
    assert!(vrf_a_rib.routes_for_prefix(blocked_net).is_none());

    // Provenance records automatic BGP Route-Target leaking.
    let prov = dp.vrf_leak_provenance("pe1");
    assert!(prov.iter().any(|p| {
        p.source_vrf == "VRF_B"
            && p.target_vrf == "VRF_A"
            && p.prefix == b_net
            && p.mechanism
                == VrfLeakMechanism::BgpRouteTarget {
                    route_target: "65001:200".to_string(),
                }
    }));

    // End-to-end concrete traceroute from ce_a -> ce_b crosses pe1(VRF_A) -> pe1(VRF_B) -> ce_b!
    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("ce_a", "VRF_A"),
        icmp_flow(Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(198, 51, 100, 2)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hop_pairs: Vec<(&str, &str)> = traces[0]
        .hops
        .iter()
        .map(|h| (h.node.as_str(), h.vrf.as_str()))
        .collect();
    assert_eq!(
        hop_pairs,
        vec![
            ("ce_a", "VRF_A"),
            ("pe1", "VRF_A"),
            ("pe1", "VRF_B"),
            ("ce_b", "VRF_B"),
        ]
    );
}

#[test]
fn junos_rib_groups_cross_vrf_leaking_and_traceroute() {
    let junos_pe = "\
set system host-name pe_junos
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24
set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/24
set interfaces lo0 unit 1 family inet address 203.0.113.1/32
set routing-instances VRF_A instance-type virtual-router
set routing-instances VRF_A interface ge-0/0/0.0
set routing-instances VRF_A interface lo0.1
set routing-instances VRF_B instance-type virtual-router
set routing-instances VRF_B interface ge-0/0/1.0
set policy-options prefix-list PL_192 192.0.2.0/24
set policy-options policy-statement ONLY_192 term t1 from prefix-list PL_192
set policy-options policy-statement ONLY_192 term t1 then accept
set routing-options rib-groups LEAK_A_TO_B export-rib VRF_A.inet.0
set routing-options rib-groups LEAK_A_TO_B import-rib [ VRF_A.inet.0 VRF_B.inet.0 ]
set routing-options rib-groups LEAK_A_TO_B import-policy ONLY_192
";

    let snap = NetworkSnapshot::new()
        .with_device("pe_junos", parse_device(Platform::JuniperJunos, junos_pe));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let vrf_b_rib = dp.vrf_rib("pe_junos", "VRF_B").expect("VRF_B rib");
    let p_192: IpPrefix = "192.0.2.0/24".parse().expect("prefix");
    let p_203: IpPrefix = "203.0.113.1/32".parse().expect("prefix");
    let leaked = vrf_b_rib
        .routes_for_prefix(p_192)
        .expect("192.0.2.0/24 leaked via rib-group");
    assert_eq!(
        leaked[0].next_hop,
        RibNextHop::NextVrf {
            vrf: "VRF_A".to_string()
        }
    );
    // 203.0.113.1/32 filtered by import-policy ONLY_192.
    assert!(vrf_b_rib.routes_for_prefix(p_203).is_none());

    let prov = dp.vrf_leak_provenance("pe_junos");
    assert!(prov.iter().any(|p| {
        p.source_vrf == "VRF_A"
            && p.target_vrf == "VRF_B"
            && p.prefix == p_192
            && p.mechanism
                == VrfLeakMechanism::RibGroup {
                    rib_group: "LEAK_A_TO_B".to_string(),
                }
    }));

    // Concrete traceroute from VRF_B -> 192.0.2.1 (owned by VRF_A) transitions VRF_B -> VRF_A and is Accepted!
    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("pe_junos", "VRF_B"),
        icmp_flow(Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(192, 0, 2, 1)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let vrfs: Vec<&str> = traces[0].hops.iter().map(|h| h.vrf.as_str()).collect();
    assert_eq!(vrfs, vec!["VRF_B", "VRF_A"]);
}

#[test]
fn ospf_and_vrf_codecs_roundtrip_ios_eos_junos_xr() {
    // Cisco IOS roundtrip
    let ios_raw = "\
hostname r_ios
vrf definition CUST_A
 rd 65001:1
 route-target import 65001:100
 route-target export 65001:100
 import map IMP_A
 export map EXP_A
interface Loopback0
 ip address 192.0.2.1 255.255.255.0
 ip ospf network point-to-point
router ospf 1
 router-id 192.0.2.1
 network 192.0.2.0 0.0.0.255 area 1
 area 1 stub no-summary
 default-information originate always metric 10 metric-type 1
 max-metric router-lsa
 redistribute bgp 65001 subnets metric 25 metric-type 1 route-map BGP_TO_OSPF
";
    let ios_dev = parse_device(Platform::CiscoIos, ios_raw);
    let adv = ios_dev
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "1")
        .expect("ios ospf_advanced");
    assert_eq!(adv.area_types.get(&1), Some(&OspfAreaType::TotallyStubby));
    assert!(adv.max_metric_router_lsa);
    assert_eq!(
        adv.ospf_network_type.get("Loopback0"),
        Some(&OspfNetworkType::PointToPoint)
    );
    let ios_rendered =
        render_tree(&ios_dev, Platform::CiscoIos, RenderMode::Strict).expect("render ios");
    let ios_relowered = lower_tree(&ios_rendered.tree).expect("relower ios");
    assert_eq!(ios_dev.neutral.vrfs, ios_relowered.neutral.vrfs);
    assert_eq!(
        ios_dev.neutral.routing.ospf_processes,
        ios_relowered.neutral.routing.ospf_processes
    );

    // Cisco IOS-XR VRF leaking roundtrip
    let xr_raw = "\
hostname r_xr
vrf CUST_X
 description Customer X
 address-family ipv4 unicast
  import route-target
   65001:10
  export route-target
   65001:20
  import route-policy RP_IN
  export route-policy RP_OUT
";
    let xr_dev = parse_device(Platform::CiscoXr, xr_raw);
    let xr_vrf = xr_dev.neutral.vrfs.get("CUST_X").expect("CUST_X");
    assert!(xr_vrf.import_route_targets.contains("65001:10"));
    assert!(xr_vrf.export_route_targets.contains("65001:20"));
    let xr_rendered =
        render_tree(&xr_dev, Platform::CiscoXr, RenderMode::Strict).expect("render xr");
    let xr_relowered = lower_tree(&xr_rendered.tree).expect("relower xr");
    assert_eq!(xr_dev.neutral, xr_relowered.neutral);

    // Junos rib-groups + OSPF overload + p2p roundtrip
    let junos_raw = "\
set system host-name r_junos
set routing-options rib-groups RG1 export-rib inet.0
set routing-options rib-groups RG1 import-rib inet.0
set routing-options rib-groups RG1 import-rib VRF_A.inet.0
set routing-options rib-groups RG1 import-policy POL1
set protocols ospf area 0.0.0.1 stub no-summaries
set protocols ospf area 0.0.0.1 interface ge-0/0/0.0 interface-type p2p
set protocols ospf overload
";
    let junos_dev = parse_device(Platform::JuniperJunos, junos_raw);
    assert!(
        junos_dev
            .vendor_ext
            .as_deref()
            .is_some_and(|e| e.data().rib_groups.contains_key("RG1"))
    );
    let junos_rendered =
        render_tree(&junos_dev, Platform::JuniperJunos, RenderMode::Strict).expect("render junos");
    let junos_relowered = lower_tree(&junos_rendered.tree).expect("relower junos");
    assert_eq!(
        junos_dev
            .vendor_ext
            .as_deref()
            .map(|e| &e.data().rib_groups),
        junos_relowered
            .vendor_ext
            .as_deref()
            .map(|e| &e.data().rib_groups)
    );
    assert_eq!(
        junos_dev.neutral.routing.ospf_processes,
        junos_relowered.neutral.routing.ospf_processes
    );
}

#[test]
fn ospf_vrf_ir_helpers_coverage() {
    let empty_adv = OspfAdvancedConfig::default();
    assert!(empty_adv.is_empty());
    assert_eq!(
        empty_adv.effective_area_type(
            1,
            Some(&OspfArea {
                id: 1,
                stub: true,
                nssa: false
            })
        ),
        OspfAreaType::Stub
    );
    assert_eq!(
        empty_adv.effective_area_type(
            2,
            Some(&OspfArea {
                id: 2,
                stub: false,
                nssa: true
            })
        ),
        OspfAreaType::Nssa
    );
    assert_eq!(empty_adv.effective_area_type(0, None), OspfAreaType::Normal);
    assert_eq!(
        empty_adv.effective_network_type("Loopback0"),
        OspfNetworkType::Loopback
    );
    assert_eq!(
        empty_adv.effective_network_type("GigabitEthernet0/0"),
        OspfNetworkType::Broadcast
    );
    assert_eq!(
        empty_adv.redistribute_route_map(OspfRedistributeSource::Connected),
        None
    );
}

#[test]
fn junos_rib_group_helpers_coverage() {
    assert_eq!(junos_rib_name_to_vrf("inet.0"), DEFAULT_VRF);
    assert_eq!(junos_rib_name_to_vrf("inet6.0"), DEFAULT_VRF);
    assert_eq!(junos_rib_name_to_vrf("VRF_A.inet.0"), "VRF_A");
    assert_eq!(junos_rib_name_to_vrf("VRF_B.inet6.0"), "VRF_B");
    assert_eq!(vrf_to_junos_rib_name(DEFAULT_VRF), "inet.0");
    assert_eq!(vrf_to_junos_rib_name("VRF_A"), "VRF_A.inet.0");
    let empty_rg = RibGroup::default();
    assert_eq!(empty_rg.source_vrf(), None);
    assert_eq!(empty_rg.target_vrfs(), Vec::<&str>::new());
}

#[test]
fn ospf_vrf_codec_variants_ios_eos_xr_junos() {
    // IOS advanced variants: address-family ipv4 RTs, NSSA flags, broadcast/loopback, default route-map
    let ios_raw = "\
hostname r_ios_var
vrf definition V1
 address-family ipv4
  route-target import 65001:1
  route-target export 65001:2
  route-target both 65001:3
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip ospf network broadcast
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip ospf network loopback
router ospf 1
 router-id 192.0.2.1
 passive-interface default
 no passive-interface default
 network 198.51.100.0 0.0.0.3 area 2
 area 2 nssa no-redistribution no-summary default-information-originate
 default-information originate metric 5 metric-type 2 route-map RM_DEF
 redistribute connected subnets metric 10 metric-type 1 route-map RM_CONN
";
    let ios_dev = parse_device(Platform::CiscoIos, ios_raw);
    let adv = ios_dev
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "1")
        .expect("adv");
    assert!(!adv.is_empty());
    assert_eq!(
        adv.redistribute_route_map(OspfRedistributeSource::Connected),
        Some("RM_CONN")
    );
    let ios_rendered =
        render_tree(&ios_dev, Platform::CiscoIos, RenderMode::Strict).expect("render ios");
    assert_ne!(
        ios_rendered.tree.lines(ios_rendered.tree.root, false),
        Vec::<String>::new()
    );

    // EOS BGP VRF route-targets + OSPF NSSA
    let eos_raw = "\
hostname r_eos_var
vrf instance CUST_E
router bgp 65001
 vrf CUST_E
  route-target import ipv4 65001:10
  route-target export evpn 65001:20
  route-target both 65001:30
router ospf 1
 area 1 stub
 area 2 nssa default-information-originate
";
    let eos_dev = parse_device(Platform::AristaEos, eos_raw);
    let cust_e = eos_dev.neutral.vrfs.get("CUST_E").expect("CUST_E");
    assert!(cust_e.import_route_targets.contains("65001:10"));
    assert!(cust_e.export_route_targets.contains("65001:20"));
    assert!(cust_e.import_route_targets.contains("65001:30"));
    assert!(cust_e.export_route_targets.contains("65001:30"));
    let eos_rendered =
        render_tree(&eos_dev, Platform::AristaEos, RenderMode::Strict).expect("render eos");
    assert_ne!(
        eos_rendered.tree.lines(eos_rendered.tree.root, false),
        Vec::<String>::new()
    );

    // Cisco IOS-XR inline route-targets
    let xr_raw = "\
hostname r_xr_var
vrf CUST_XR
 address-family ipv4 unicast
  import route-target 65001:41
  export route-target 65001:42
";
    let xr_dev = parse_device(Platform::CiscoXr, xr_raw);
    let cust_xr = xr_dev.neutral.vrfs.get("CUST_XR").expect("CUST_XR");
    assert!(cust_xr.import_route_targets.contains("65001:41"));
    assert!(cust_xr.export_route_targets.contains("65001:42"));

    // Junos NSSA no-summaries, default-lsa, broadcast, vrf-target, interface-routes rib-group
    let junos_raw = "\
set system host-name r_junos_var
set routing-instances VRF_J instance-type vrf
set routing-instances VRF_J vrf-target target:65001:9
set routing-instances VRF_J vrf-target import target:65001:10
set routing-instances VRF_J vrf-target export target:65001:11
set routing-options interface-routes rib-group inet RG_J
set protocols ospf area 0.0.0.2 nssa no-summaries
set protocols ospf area 0.0.0.2 nssa default-lsa default-metric 1
set protocols ospf area 0.0.0.2 interface ge-0/0/1.0 interface-type broadcast
";
    let junos_dev = parse_device(Platform::JuniperJunos, junos_raw);
    let vrf_j = junos_dev.neutral.vrfs.get("VRF_J").expect("VRF_J");
    assert!(vrf_j.import_route_targets.contains("65001:9"));
    assert!(vrf_j.import_route_targets.contains("65001:10"));
    assert!(vrf_j.export_route_targets.contains("65001:11"));
    let junos_rendered =
        render_tree(&junos_dev, Platform::JuniperJunos, RenderMode::Strict).expect("render junos");
    assert_ne!(
        junos_rendered.tree.lines(junos_rendered.tree.root, false),
        Vec::<String>::new()
    );
}

#[test]
fn ospf_nssa_default_originate_and_default_route_map_gating() {
    let r_abr = "\
hostname r_abr
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
ip prefix-list PL_DEF seq 10 permit 0.0.0.0/0
route-map PERMIT_DEF permit 10
 match ip address prefix-list PL_DEF
router ospf 1
 router-id 192.0.2.1
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 1
 area 1 nssa default-information-originate
 default-information originate always metric 7 route-map PERMIT_DEF
";
    let r_area0 = "\
hostname r_area0
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
router ospf 1
 router-id 192.0.2.2
 network 198.51.100.0 0.0.0.3 area 0
";
    let r_nssa = "\
hostname r_nssa
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
router ospf 1
 router-id 192.0.2.3
 network 198.51.100.4 0.0.0.3 area 1
 area 1 nssa
";

    let snap = NetworkSnapshot::new()
        .with_device("r_abr", parse_device(Platform::CiscoIos, r_abr))
        .with_device("r_area0", parse_device(Platform::CiscoIos, r_area0))
        .with_device("r_nssa", parse_device(Platform::CiscoIos, r_nssa));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    let def_pfx: IpPrefix = "0.0.0.0/0".parse().expect("prefix");

    // Area 0 receives Type-5 E2 default with metric 7 permitted by PERMIT_DEF.
    let a0_def = dp
        .vrf_rib("r_area0", DEFAULT_VRF)
        .expect("a0 rib")
        .routes_for_prefix(def_pfx)
        .expect("a0 default");
    assert_eq!(a0_def[0].protocol, RouteProtocol::OspfE2);
    assert_eq!(a0_def[0].metric, 7);

    // NSSA Area 1 receives Type-7 E2 default originated by `area 1 nssa default-information-originate`.
    let nssa_def = dp
        .vrf_rib("r_nssa", DEFAULT_VRF)
        .expect("nssa rib")
        .routes_for_prefix(def_pfx)
        .expect("nssa Type-7 default");
    assert_eq!(nssa_def[0].protocol, RouteProtocol::OspfE2);
    assert_eq!(nssa_def[0].metric, 1);
}

// ---------------------------------------------------------------------------
// Upstream Batfish corpus parity tests (require `.cache/batfish-corpus/`)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_edge() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping upstream_batfish_ospf_edge: .cache/batfish-corpus not found");
        return;
    };
    let dir = corpus
        .join("projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-edge/configs");
    let snap = NetworkSnapshot::new()
        .with_device("A1", load_ios_config_file(&dir.join("A1")))
        .with_device("A2", load_ios_config_file(&dir.join("A2")))
        .with_device("FWL", load_ios_config_file(&dir.join("FWL")));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let default_pfx: IpPrefix = "0.0.0.0/0".parse().expect("prefix");
    for node in ["A1", "A2"] {
        let rib = dp.vrf_rib(node, DEFAULT_VRF).expect("node rib");
        let routes = rib
            .routes_for_prefix(default_pfx)
            .expect("default route originated by FWL");
        assert_eq!(routes[0].protocol, RouteProtocol::OspfE2);
        assert_eq!(routes[0].metric, 1);
    }
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_loopback_routes() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping upstream_batfish_ospf_loopback_routes: .cache/batfish-corpus not found"
        );
        return;
    };
    let dir = corpus.join(
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-loopback-routes/configs",
    );
    let snap = NetworkSnapshot::new()
        .with_device("advertiser", load_ios_config_file(&dir.join("advertiser")))
        .with_device("listener", load_ios_config_file(&dir.join("listener")));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let listener_rib = dp.vrf_rib("listener", DEFAULT_VRF).expect("listener rib");
    // Loopback61 (192.168.61.4/24) must be advertised as /32 host route!
    let lo_32: IpPrefix = "192.168.61.4/32".parse().expect("prefix");
    let lo_24: IpPrefix = "192.168.61.0/24".parse().expect("prefix");
    assert!(listener_rib.routes_for_prefix(lo_32).is_some());
    assert!(listener_rib.routes_for_prefix(lo_24).is_none());
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ios_ospf_passive() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping upstream_batfish_ios_ospf_passive: .cache/batfish-corpus not found");
        return;
    };
    let dir = corpus.join(
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-ospf-passive/configs",
    );
    let p1 = load_ios_config_file(&dir.join("ios-ospf-passive1"));
    let p2 = load_ios_config_file(&dir.join("ios-ospf-passive2"));

    let ospf1 = &p1.neutral.routing.ospf_processes[0];
    let ospf2 = &p2.neutral.routing.ospf_processes[0];
    // passive1: Ethernet1 passive, Ethernet2 active (`no passive-interface default` reset prior passive Ethernet2).
    assert!(ospf1.is_interface_passive("Ethernet1"));
    assert!(!ospf1.is_interface_passive("Ethernet2"));
    // passive2: Ethernet1 active, Ethernet2 passive (`passive-interface default` reset prior active Ethernet2).
    assert!(!ospf2.is_interface_passive("Ethernet1"));
    assert!(ospf2.is_interface_passive("Ethernet2"));
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_default_originate() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping upstream_batfish_ospf_default_originate: .cache/batfish-corpus not found"
        );
        return;
    };
    let dir = corpus.join(
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-default-originate/configs",
    );
    let area0 = load_ios_config_file(&dir.join("ios-area-0"));
    let area1_nssa = load_ios_config_file(&dir.join("ios-area-1-nssa"));
    let default_pfx: IpPrefix = "0.0.0.0/0".parse().expect("prefix");

    // 1. originator-always -> area 0 gets 0.0.0.0/0 (E2), NSSA area 1 does NOT get Type-5 default.
    let snap_always = NetworkSnapshot::new()
        .with_device("ios-area-0", area0.clone())
        .with_device("ios-area-1-nssa", area1_nssa.clone())
        .with_device(
            "originator-always",
            load_ios_config_file(&dir.join("originator-always")),
        );
    let dp_always = Dataplane::from_snapshot(&snap_always);
    assert!(
        dp_always
            .vrf_rib("ios-area-0", DEFAULT_VRF)
            .expect("rib")
            .routes_for_prefix(default_pfx)
            .is_some()
    );
    assert!(
        dp_always
            .vrf_rib("ios-area-1-nssa", DEFAULT_VRF)
            .expect("rib")
            .routes_for_prefix(default_pfx)
            .is_none()
    );

    // 2. originator-static-route -> has `ip route 0.0.0.0 0.0.0.0 Null0` -> area 0 gets 0.0.0.0/0.
    let snap_static = NetworkSnapshot::new()
        .with_device("ios-area-0", area0.clone())
        .with_device("ios-area-1-nssa", area1_nssa.clone())
        .with_device(
            "originator-static-route",
            load_ios_config_file(&dir.join("originator-static-route")),
        );
    let dp_static = Dataplane::from_snapshot(&snap_static);
    assert!(
        dp_static
            .vrf_rib("ios-area-0", DEFAULT_VRF)
            .expect("rib")
            .routes_for_prefix(default_pfx)
            .is_some()
    );

    // 3. originator-no-route -> no 0.0.0.0/0 in RIB -> area 0 does NOT get 0.0.0.0/0.
    let snap_none = NetworkSnapshot::new()
        .with_device("ios-area-0", area0)
        .with_device("ios-area-1-nssa", area1_nssa)
        .with_device(
            "originator-no-route",
            load_ios_config_file(&dir.join("originator-no-route")),
        );
    let dp_none = Dataplane::from_snapshot(&snap_none);
    assert!(
        dp_none
            .vrf_rib("ios-area-0", DEFAULT_VRF)
            .expect("rib")
            .routes_for_prefix(default_pfx)
            .is_none()
    );
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_no_redistribution() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping upstream_batfish_ospf_no_redistribution: .cache/batfish-corpus not found"
        );
        return;
    };
    let dir = corpus.join(
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-no-redistribution/configs",
    );
    let area0 = load_ios_config_file(&dir.join("ios-area-0"));
    let area1_nssa = load_ios_config_file(&dir.join("ios-area-1-nssa"));
    let abr_lo: IpPrefix = "10.10.10.10/32".parse().expect("prefix");

    // 1. ios-abr (regular NSSA): Loopback1 redistributed into BOTH area 0 and NSSA area 1.
    let snap_with = NetworkSnapshot::new()
        .with_device("ios-area-0", area0.clone())
        .with_device("ios-area-1-nssa", area1_nssa.clone())
        .with_device("ios-abr", load_ios_config_file(&dir.join("ios-abr")));
    let dp_with = Dataplane::from_snapshot(&snap_with);
    assert!(
        dp_with
            .vrf_rib("ios-area-0", DEFAULT_VRF)
            .expect("rib")
            .routes_for_prefix(abr_lo)
            .is_some()
    );
    assert!(
        dp_with
            .vrf_rib("ios-area-1-nssa", DEFAULT_VRF)
            .expect("rib")
            .routes_for_prefix(abr_lo)
            .is_some()
    );

    // 2. ios-abr-no-redistribution (`area 1 nssa no-redistribution`): Loopback1 enters area 0, NOT NSSA area 1!
    let snap_no = NetworkSnapshot::new()
        .with_device("ios-area-0", area0)
        .with_device("ios-area-1-nssa", area1_nssa)
        .with_device(
            "ios-abr-no-redistribution",
            load_ios_config_file(&dir.join("ios-abr-no-redistribution")),
        );
    let dp_no = Dataplane::from_snapshot(&snap_no);
    assert!(
        dp_no
            .vrf_rib("ios-area-0", DEFAULT_VRF)
            .expect("rib")
            .routes_for_prefix(abr_lo)
            .is_some()
    );
    assert!(
        dp_no
            .vrf_rib("ios-area-1-nssa", DEFAULT_VRF)
            .expect("rib")
            .routes_for_prefix(abr_lo)
            .is_none()
    );
}
