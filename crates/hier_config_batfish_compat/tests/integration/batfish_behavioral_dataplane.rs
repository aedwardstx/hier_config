//! High-signal behavioral control-plane and forwarding tests ported from
//! upstream Batfish Java test suites:
//! - `projects/allinone/src/test/java/org/batfish/e2e/*Test.java`
//! - `projects/batfish/src/test/java/org/batfish/dataplane/*Test.java`
//!
//! Every test is self-contained using inline `NeutralConfig` / `NetworkSnapshot`
//! (or inline vendor config lowered through `hier_config_codecs`) so it always
//! executes in CI without `BATFISH_CORPUS_DIR`. When `BATFISH_CORPUS_DIR` (or
//! `.cache/batfish-corpus`) is present, selected tests additionally cross-check
//! the corresponding upstream Batfish testrig.
//!
//! Genuine unmodeled corner cases discovered during porting are captured in
//! dedicated `#[ignore = "KNOWN GAP: ..."]` tests with exact unweakened
//! assertions so they serve as a live parity backlog.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use hier_config_batfish_compat::BatfishSnapshotLoader;
use hier_config_core::Platform;
use hier_config_dataplane::{
    DEFAULT_BGP_LOCAL_PREFERENCE, Dataplane, Flow, FlowDisposition, RouteProtocol, StartLocation,
    TcpFlags, Trace, TraceHopStep, TracerouteEngine, TrackEvaluator,
};
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix, NatDirection, NatKind, NatRule, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, PbrEntry, PbrPolicy, ResidualConfig, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, SecretValue, StaticRoute, StaticRouteNextHop,
    SwitchportMode, TrackKind, TrackObject, VxlanVniConfig,
};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, BgpSessionStatusQuestion, DetectLoopsQuestion,
    EvpnL3VniPropertiesQuestion, EvpnRibQuestion, RoutesQuestion,
};
use hier_config_topology::{
    BorderInterfaceInfo, HostEndpoint, IspConfiguration, Layer1Edge, Layer1Topology,
    NetworkSnapshot, NodeInterface, NodeInterfacePair, apply_isp_configuration,
};

// ---------------------------------------------------------------------------
// Shared fixture & assertion helpers
// ---------------------------------------------------------------------------

fn is_readable_corpus(root: &Path) -> bool {
    fs::read_dir(root.join("projects")).is_ok()
}

fn find_corpus_dir() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("BATFISH_CORPUS_DIR") {
        let p = PathBuf::from(env_path);
        return is_readable_corpus(&p).then_some(p);
    }
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .ok()?;
    let direct = workspace_root.join(".cache/batfish-corpus");
    if is_readable_corpus(&direct) {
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
            if is_readable_corpus(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn load_corpus_rig(corpus: &Path, rel_dir: &str) -> (NetworkSnapshot, Dataplane) {
    let dir = corpus.join(rel_dir);
    assert!(dir.is_dir(), "expected corpus rig at {}", dir.display());
    let loaded = BatfishSnapshotLoader::new()
        .load(&dir)
        .unwrap_or_else(|e| panic!("failed to load corpus rig '{rel_dir}': {e}"));
    let dp = Dataplane::from_snapshot(&loaded.snapshot);
    assert!(
        dp.report().converged,
        "corpus rig '{rel_dir}' did not converge: {:?}",
        dp.report()
    );
    (loaded.snapshot, dp)
}

fn ip4(s: &str) -> IpAddr {
    IpAddr::V4(s.parse::<Ipv4Addr>().expect("valid IPv4"))
}

fn pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid IpPrefix")
}

fn pfx4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid Ipv4Prefix")
}

fn make_device(hostname: &str, platform: Platform) -> NeutralConfig {
    let mut cfg = NeutralConfig::default();
    cfg.system.hostname = Some(hostname.to_string());
    cfg.tap_platform(platform)
}

trait NeutralConfigExt: Sized {
    fn tap_platform(self, _platform: Platform) -> Self {
        self
    }
}

impl NeutralConfigExt for NeutralConfig {}

fn add_iface(cfg: &mut NeutralConfig, name: &str, addr: &str) {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(pfx4(addr));
    cfg.interfaces.insert(name.to_string(), iface);
}

fn add_iface_in_vrf(cfg: &mut NeutralConfig, name: &str, vrf: &str, addr: &str) {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().vrf = Some(vrf.to_string());
    iface.l3_mut().ipv4_addresses.push(pfx4(addr));
    cfg.interfaces.insert(name.to_string(), iface);
}

fn add_static(cfg: &mut NeutralConfig, prefix: &str, next_hop: StaticRouteNextHop) {
    cfg.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: pfx(prefix),
        next_hop,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
}

fn add_bgp_neighbor(
    proc: &mut BgpProcess,
    peer_ip: &str,
    remote_as: u32,
    configure: impl FnOnce(&mut BgpNeighbor),
) {
    let addr = ip4(peer_ip);
    let mut nbr = BgpNeighbor::new(addr);
    nbr.remote_as = Some(remote_as);
    configure(&mut nbr);
    proc.neighbors.insert(addr, nbr);
}

fn wrap_device(name: &str, platform: Platform, mut model: NeutralConfig) -> NeutralDeviceConfig {
    model.system.hostname = Some(name.to_string());
    NeutralDeviceConfig::new(model, ResidualConfig::empty_for_platform(platform))
}

fn snapshot_from_devices(
    devices: impl IntoIterator<Item = (String, Platform, NeutralConfig)>,
) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();
    for (name, platform, cfg) in devices {
        snap = snap.with_device(name.clone(), wrap_device(&name, platform, cfg));
    }
    snap
}

fn converge(snap: &NetworkSnapshot) -> Dataplane {
    let dp = Dataplane::from_snapshot(snap);
    assert!(
        dp.report().converged,
        "dataplane did not converge: {:?}",
        dp.report()
    );
    dp
}

fn icmp_flow(src: &str, dst: &str) -> Flow {
    Flow {
        src_ip: ip4(src),
        dst_ip: ip4(dst),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

fn tcp_bgp_syn_flow(src: &str, dst: &str) -> Flow {
    Flow {
        src_ip: ip4(src),
        dst_ip: ip4(dst),
        ip_protocol: 6,
        src_port: 49152,
        dst_port: 179,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

fn last_egress_iface(trace: &Trace) -> Option<&str> {
    trace.hops.last()?.steps.iter().rev().find_map(|s| match s {
        TraceHopStep::DeliveredToSubnet { egress_iface }
        | TraceHopStep::ExitsNetwork { egress_iface }
        | TraceHopStep::Transmitted { egress_iface, .. } => Some(egress_iface.as_str()),
        _ => None,
    })
}

fn has_rib_prefix(dp: &Dataplane, node: &str, vrf: &str, prefix: &str) -> bool {
    dp.vrf_rib(node, vrf)
        .and_then(|r| r.routes_for_prefix(pfx(prefix)))
        .is_some_and(|routes| !routes.is_empty())
}

fn has_rib_prefix_proto(
    dp: &Dataplane,
    node: &str,
    vrf: &str,
    prefix: &str,
    proto: RouteProtocol,
) -> bool {
    dp.vrf_rib(node, vrf)
        .and_then(|r| r.routes_for_prefix(pfx(prefix)))
        .is_some_and(|routes| routes.iter().any(|r| r.protocol == proto))
}

fn acl_deny_all(name: &str) -> IpAccessList {
    IpAccessList {
        name: name.to_string(),
        lines: vec![AclLine {
            name: None,
            sequence: Some(10),
            action: AclAction::Deny,
            protocol: IpProtocol::Any,
            src_prefix: None,
            dst_prefix: None,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            log: false,
            src_object_group: None,
            dst_object_group: None,
            service_object_group: None,
            dscps: Vec::new(),
            ttl: None,
            tracked: false,
            interface_match: None,
        }],
    }
}

fn acl_permit_dst(name: &str, dst: &str) -> IpAccessList {
    IpAccessList {
        name: name.to_string(),
        lines: vec![AclLine {
            name: None,
            sequence: Some(10),
            action: AclAction::Permit,
            protocol: IpProtocol::Any,
            src_prefix: None,
            dst_prefix: Some(pfx4(dst)),
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            log: false,
            src_object_group: None,
            dst_object_group: None,
            service_object_group: None,
            dscps: Vec::new(),
            ttl: None,
            tracked: false,
            interface_match: None,
        }],
    }
}

// ---------------------------------------------------------------------------
// 1. BgpWithdrawalTest#testWithdrawals
// ---------------------------------------------------------------------------

#[test]
fn test_01_bgp_withdrawal_and_replacement() {
    // Topology: A(AS1) -- S(AS2) -- M1(AS4) -- M2(AS5) -- B(AS3)
    //                       |
    //                     L(AS6)
    // Both A and B originate 5.5.5.5/32. S prefers routes from M1 via higher
    // weight (500) despite the longer AS path [4, 5, 3] vs [1].
    // L initially receives [2, 1] and must end up with ONLY [2, 4, 5, 3].
    let target = pfx("5.5.5.5/32");

    let mut a = make_device("a", Platform::CiscoIos);
    add_iface(&mut a, "Ethernet0", "10.0.1.1/30");
    add_static(&mut a, "5.5.5.5/32", StaticRouteNextHop::Discard);
    let mut bgp_a = BgpProcess::new(1);
    bgp_a.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp_a.redistribute_static = true;
    add_bgp_neighbor(&mut bgp_a, "10.0.1.2", 2, |_| {});
    a.routing.bgp_processes.push(bgp_a);

    let mut b = make_device("b", Platform::CiscoIos);
    add_iface(&mut b, "Ethernet0", "10.0.4.2/30");
    add_static(&mut b, "5.5.5.5/32", StaticRouteNextHop::Discard);
    let mut bgp_b = BgpProcess::new(3);
    bgp_b.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    bgp_b.redistribute_static = true;
    add_bgp_neighbor(&mut bgp_b, "10.0.4.1", 5, |_| {});
    b.routing.bgp_processes.push(bgp_b);

    let mut m2 = make_device("m2", Platform::CiscoIos);
    add_iface(&mut m2, "Ethernet0", "10.0.4.1/30");
    add_iface(&mut m2, "Ethernet1", "10.0.3.2/30");
    let mut bgp_m2 = BgpProcess::new(5);
    bgp_m2.router_id = Some(Ipv4Addr::new(5, 5, 5, 5));
    add_bgp_neighbor(&mut bgp_m2, "10.0.4.2", 3, |_| {});
    add_bgp_neighbor(&mut bgp_m2, "10.0.3.1", 4, |_| {});
    m2.routing.bgp_processes.push(bgp_m2);

    let mut m1 = make_device("m1", Platform::CiscoIos);
    add_iface(&mut m1, "Ethernet0", "10.0.3.1/30");
    add_iface(&mut m1, "Ethernet1", "10.0.2.2/30");
    let mut bgp_m1 = BgpProcess::new(4);
    bgp_m1.router_id = Some(Ipv4Addr::new(4, 4, 4, 4));
    // Matches upstream M1 config: prefer M2 (weight 60) over S (weight 50).
    add_bgp_neighbor(&mut bgp_m1, "10.0.3.2", 5, |n| {
        n.weight = Some(60);
    });
    add_bgp_neighbor(&mut bgp_m1, "10.0.2.1", 2, |n| {
        n.weight = Some(50);
    });
    m1.routing.bgp_processes.push(bgp_m1);

    let mut s = make_device("s", Platform::CiscoIos);
    add_iface(&mut s, "Ethernet0", "10.0.1.2/30");
    add_iface(&mut s, "Ethernet1", "10.0.2.1/30");
    add_iface(&mut s, "Ethernet2", "10.0.5.1/30");
    let mut bgp_s = BgpProcess::new(2);
    bgp_s.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    add_bgp_neighbor(&mut bgp_s, "10.0.1.1", 1, |_| {});
    add_bgp_neighbor(&mut bgp_s, "10.0.2.2", 4, |n| {
        n.weight = Some(500);
    });
    add_bgp_neighbor(&mut bgp_s, "10.0.5.2", 6, |_| {});
    s.routing.bgp_processes.push(bgp_s);

    let mut l = make_device("l", Platform::CiscoIos);
    add_iface(&mut l, "Ethernet0", "10.0.5.2/30");
    let mut bgp_l = BgpProcess::new(6);
    bgp_l.router_id = Some(Ipv4Addr::new(6, 6, 6, 6));
    add_bgp_neighbor(&mut bgp_l, "10.0.5.1", 2, |_| {});
    l.routing.bgp_processes.push(bgp_l);

    let snap = snapshot_from_devices([
        ("a".into(), Platform::CiscoIos, a),
        ("b".into(), Platform::CiscoIos, b),
        ("m1".into(), Platform::CiscoIos, m1),
        ("m2".into(), Platform::CiscoIos, m2),
        ("s".into(), Platform::CiscoIos, s),
        ("l".into(), Platform::CiscoIos, l),
    ]);
    let dp = converge(&snap);

    // M2 -> [3], M1 -> [5, 3]
    let m2_route = &dp.bgp_routes("m2", DEFAULT_VRF).expect("m2 bgp")[&target];
    assert_eq!(m2_route.as_path, vec![3]);
    let m1_route = &dp.bgp_routes("m1", DEFAULT_VRF).expect("m1 bgp")[&target];
    assert_eq!(m1_route.as_path, vec![5, 3]);

    // S prefers B->M2->M1 ([4, 5, 3]) and retains A ([1]) as backup.
    let s_route = &dp.bgp_routes("s", DEFAULT_VRF).expect("s bgp")[&target];
    assert_eq!(s_route.as_path, vec![4, 5, 3]);
    let s_backups = &dp.backup_bgp_routes("s", DEFAULT_VRF).expect("s backups")[&target];
    assert!(
        s_backups.iter().any(|r| r.as_path == vec![1]),
        "S must keep A's [1] route as backup, got: {s_backups:?}"
    );

    // L must have ONLY B->M2->M1->S ([2, 4, 5, 3]) after A's path is withdrawn.
    let l_route = &dp.bgp_routes("l", DEFAULT_VRF).expect("l bgp")[&target];
    assert_eq!(l_route.as_path, vec![2, 4, 5, 3]);
    let l_all = &dp.backup_bgp_routes("l", DEFAULT_VRF).expect("l backups")[&target];
    assert_eq!(
        l_all.len(),
        1,
        "L must have no stale backup from A, got: {l_all:?}"
    );
}

// ---------------------------------------------------------------------------
// 2. BgpWithdrawalTest#testWithdrawalsWithAddPath
// ---------------------------------------------------------------------------

#[test]
fn test_02_bgp_withdrawal_with_add_path() {
    // Same topology as test_01, except S <-> L is iBGP (AS 2) with Add-Path
    // enabled (`add_path_send` on S, `add_path_receive` on L), and S sets a
    // lower local-pref (50) on routes learned from A so B->M2->M1 wins.
    let target = pfx("5.5.5.5/32");

    let mut a = make_device("a", Platform::JuniperJunos);
    add_iface(&mut a, "ge-0/0/0.0", "10.0.1.1/30");
    add_static(&mut a, "5.5.5.5/32", StaticRouteNextHop::Discard);
    let mut bgp_a = BgpProcess::new(1);
    bgp_a.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp_a.redistribute_static = true;
    add_bgp_neighbor(&mut bgp_a, "10.0.1.2", 2, |_| {});
    a.routing.bgp_processes.push(bgp_a);

    let mut b = make_device("b", Platform::JuniperJunos);
    add_iface(&mut b, "ge-0/0/0.0", "10.0.4.2/30");
    add_static(&mut b, "5.5.5.5/32", StaticRouteNextHop::Discard);
    let mut bgp_b = BgpProcess::new(3);
    bgp_b.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    bgp_b.redistribute_static = true;
    add_bgp_neighbor(&mut bgp_b, "10.0.4.1", 5, |_| {});
    b.routing.bgp_processes.push(bgp_b);

    let mut m2 = make_device("m2", Platform::JuniperJunos);
    add_iface(&mut m2, "ge-0/0/0.0", "10.0.4.1/30");
    add_iface(&mut m2, "ge-0/0/1.0", "10.0.3.2/30");
    let mut bgp_m2 = BgpProcess::new(5);
    bgp_m2.router_id = Some(Ipv4Addr::new(5, 5, 5, 5));
    add_bgp_neighbor(&mut bgp_m2, "10.0.4.2", 3, |_| {});
    add_bgp_neighbor(&mut bgp_m2, "10.0.3.1", 4, |_| {});
    m2.routing.bgp_processes.push(bgp_m2);

    let mut m1 = make_device("m1", Platform::JuniperJunos);
    add_iface(&mut m1, "ge-0/0/0.0", "10.0.3.1/30");
    add_iface(&mut m1, "ge-0/0/1.0", "10.0.2.2/30");
    let mut m1_low_lp = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    m1_low_lp.set_local_preference = Some(50);
    m1.policy_mut().route_policies.insert(
        "LOW_LP_FROM_S".to_string(),
        RoutePolicy {
            name: "LOW_LP_FROM_S".to_string(),
            statements: vec![m1_low_lp],
        },
    );
    let mut bgp_m1 = BgpProcess::new(4);
    bgp_m1.router_id = Some(Ipv4Addr::new(4, 4, 4, 4));
    add_bgp_neighbor(&mut bgp_m1, "10.0.3.2", 5, |_| {});
    add_bgp_neighbor(&mut bgp_m1, "10.0.2.1", 2, |n| {
        n.import_policy = Some("LOW_LP_FROM_S".to_string());
    });
    m1.routing.bgp_processes.push(bgp_m1);

    let mut s = make_device("s", Platform::JuniperJunos);
    add_iface(&mut s, "ge-0/0/0.0", "10.0.1.2/30");
    add_iface(&mut s, "ge-0/0/1.0", "10.0.2.1/30");
    add_iface(&mut s, "ge-0/0/2.0", "10.0.5.1/30");
    let mut low_lp = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    low_lp.set_local_preference = Some(50);
    s.policy_mut().route_policies.insert(
        "LOW_LP".to_string(),
        RoutePolicy {
            name: "LOW_LP".to_string(),
            statements: vec![low_lp],
        },
    );
    let mut bgp_s = BgpProcess::new(2);
    bgp_s.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    add_bgp_neighbor(&mut bgp_s, "10.0.1.1", 1, |n| {
        n.import_policy = Some("LOW_LP".to_string());
    });
    add_bgp_neighbor(&mut bgp_s, "10.0.2.2", 4, |_| {});
    add_bgp_neighbor(&mut bgp_s, "10.0.5.2", 2, |n| {
        n.next_hop_self = true;
        n.add_path_send = true;
    });
    s.routing.bgp_processes.push(bgp_s);

    let mut l = make_device("l", Platform::JuniperJunos);
    add_iface(&mut l, "ge-0/0/0.0", "10.0.5.2/30");
    let mut bgp_l = BgpProcess::new(2);
    bgp_l.router_id = Some(Ipv4Addr::new(6, 6, 6, 6));
    add_bgp_neighbor(&mut bgp_l, "10.0.5.1", 2, |n| {
        n.add_path_receive = true;
    });
    l.routing.bgp_processes.push(bgp_l);

    let snap = snapshot_from_devices([
        ("a".into(), Platform::JuniperJunos, a),
        ("b".into(), Platform::JuniperJunos, b),
        ("m1".into(), Platform::JuniperJunos, m1),
        ("m2".into(), Platform::JuniperJunos, m2),
        ("s".into(), Platform::JuniperJunos, s),
        ("l".into(), Platform::JuniperJunos, l),
    ]);
    let dp = converge(&snap);

    let s_route = &dp.bgp_routes("s", DEFAULT_VRF).expect("s bgp")[&target];
    assert_eq!(s_route.as_path, vec![4, 5, 3]);
    assert_eq!(s_route.local_preference, DEFAULT_BGP_LOCAL_PREFERENCE);

    // L is iBGP with S, so AS 2 is not prepended; L must have [4, 5, 3].
    let l_route = &dp.bgp_routes("l", DEFAULT_VRF).expect("l bgp")[&target];
    assert_eq!(l_route.as_path, vec![4, 5, 3]);
    assert!(!l_route.is_ebgp);
}

// ---------------------------------------------------------------------------
// 3. BgpForwardingContextTest (Junos forwarding-context master)
// ---------------------------------------------------------------------------

#[test]
fn test_03_bgp_forwarding_context_cross_vrf_session() {
    // Two routers each have BGP configured in non-default VRF `MY-VRF`, but
    // the local loopback IPs (10.0.0.1/32, 10.0.0.2/32) live in `default` VRF.
    let mut r1 = make_device("r1", Platform::JuniperJunos);
    r1.vrfs.insert(
        "MY-VRF".to_string(),
        NeutralVrf {
            name: "MY-VRF".to_string(),
            ..NeutralVrf::default()
        },
    );
    add_iface(&mut r1, "ge-0/0/0.0", "192.168.0.1/30");
    add_iface(&mut r1, "lo0.0", "10.0.0.1/32");
    add_static(
        &mut r1,
        "10.0.0.2/32",
        StaticRouteNextHop::Ip {
            address: ip4("192.168.0.2"),
        },
    );
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.vrf = "MY-VRF".to_string();
    bgp1.router_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    add_bgp_neighbor(&mut bgp1, "10.0.0.2", 65002, |n| {
        n.local_address = Some(ip4("10.0.0.1"));
        n.ebgp_multihop = Some(2);
        n.session_vrf = Some(DEFAULT_VRF.to_string());
    });
    r1.routing.bgp_processes.push(bgp1);

    let mut r2 = make_device("r2", Platform::JuniperJunos);
    r2.vrfs.insert(
        "MY-VRF".to_string(),
        NeutralVrf {
            name: "MY-VRF".to_string(),
            ..NeutralVrf::default()
        },
    );
    add_iface(&mut r2, "ge-0/0/0.0", "192.168.0.2/30");
    add_iface(&mut r2, "lo0.0", "10.0.0.2/32");
    add_static(
        &mut r2,
        "10.0.0.1/32",
        StaticRouteNextHop::Ip {
            address: ip4("192.168.0.1"),
        },
    );
    let mut bgp2 = BgpProcess::new(65002);
    bgp2.vrf = "MY-VRF".to_string();
    bgp2.router_id = Some(Ipv4Addr::new(10, 0, 0, 2));
    add_bgp_neighbor(&mut bgp2, "10.0.0.1", 65001, |n| {
        n.local_address = Some(ip4("10.0.0.2"));
        n.ebgp_multihop = Some(2);
        n.session_vrf = Some(DEFAULT_VRF.to_string());
    });
    r2.routing.bgp_processes.push(bgp2);

    let snap = snapshot_from_devices([
        ("r1".into(), Platform::JuniperJunos, r1),
        ("r2".into(), Platform::JuniperJunos, r2),
    ]);
    let dp = converge(&snap);

    let status = BgpSessionStatusQuestion::new().execute(&dp);
    assert_eq!(status.rows().len(), 2);
    for row in status.rows() {
        assert_eq!(
            row.get("established_status")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
            "ESTABLISHED"
        );
    }
}

// ---------------------------------------------------------------------------
// 4 & 5. EbgpSessionEstablishmentTest (single-hop, 2-hop failure, multihop, ACL)
// ---------------------------------------------------------------------------

fn build_ebgp_linear_network(
    peer_is_node3: bool,
    ebgp_multihop: Option<u8>,
    deny_into_node3: bool,
) -> NetworkSnapshot {
    // node1 (1.0.0.0/31) -- (1.0.0.1/31) node2 (1.0.0.2/31) -- (1.0.0.3/31) node3
    let mut n1 = make_device("node1", Platform::CiscoIos);
    add_iface(&mut n1, "Ethernet0", "1.0.0.0/31");
    add_static(
        &mut n1,
        "1.0.0.3/32",
        StaticRouteNextHop::Ip {
            address: ip4("1.0.0.1"),
        },
    );
    add_static(&mut n1, "198.51.100.0/24", StaticRouteNextHop::Discard);

    let mut n2 = make_device("node2", Platform::CiscoIos);
    add_iface(&mut n2, "Ethernet0", "1.0.0.1/31");
    add_iface(&mut n2, "Ethernet1", "1.0.0.2/31");

    let mut n3 = make_device("node3", Platform::CiscoIos);
    add_iface(&mut n3, "Ethernet0", "1.0.0.3/31");
    add_static(
        &mut n3,
        "1.0.0.0/32",
        StaticRouteNextHop::Ip {
            address: ip4("1.0.0.2"),
        },
    );
    if deny_into_node3 {
        n3.security_mut()
            .ipv4_acls
            .insert("DENY_ALL".to_string(), acl_deny_all("DENY_ALL"));
        n3.interfaces
            .get_mut("Ethernet0")
            .expect("node3 Ethernet0")
            .security_mut()
            .ingress_ipv4_acl = Some("DENY_ALL".to_string());
    }

    let listener_ip = if peer_is_node3 { "1.0.0.3" } else { "1.0.0.1" };
    let mut bgp1 = BgpProcess::new(1);
    bgp1.router_id = Some(Ipv4Addr::new(1, 0, 0, 0));
    bgp1.redistribute_static = true;
    add_bgp_neighbor(&mut bgp1, listener_ip, 2, |n| {
        n.local_address = Some(ip4("1.0.0.0"));
        n.ebgp_multihop = ebgp_multihop;
    });
    n1.routing.bgp_processes.push(bgp1);

    let mut bgp_listener = BgpProcess::new(2);
    bgp_listener.router_id = Some(listener_ip.parse::<Ipv4Addr>().expect("valid ip"));
    add_bgp_neighbor(&mut bgp_listener, "1.0.0.0", 1, |n| {
        n.local_address = Some(ip4(listener_ip));
        n.ebgp_multihop = ebgp_multihop;
    });
    if peer_is_node3 {
        n3.routing.bgp_processes.push(bgp_listener);
    } else {
        n2.routing.bgp_processes.push(bgp_listener);
    }

    snapshot_from_devices([
        ("node1".into(), Platform::CiscoIos, n1),
        ("node2".into(), Platform::CiscoIos, n2),
        ("node3".into(), Platform::CiscoIos, n3),
    ])
}

#[test]
fn test_04_ebgp_singlehop_success_and_twohop_failure() {
    // Case A: Directly connected single-hop eBGP (node1 <-> node2) succeeds.
    let snap_direct = build_ebgp_linear_network(false, None, false);
    let dp_direct = converge(&snap_direct);
    assert!(
        has_rib_prefix_proto(
            &dp_direct,
            "node2",
            DEFAULT_VRF,
            "198.51.100.0/24",
            RouteProtocol::Ebgp
        ),
        "single-hop eBGP between node1 and node2 must exchange routes"
    );
    let traces_direct = TracerouteEngine::new(&dp_direct).trace(
        &StartLocation::NodeVrf {
            node: "node1".into(),
            vrf: DEFAULT_VRF.into(),
        },
        tcp_bgp_syn_flow("1.0.0.0", "1.0.0.1"),
    );
    assert_eq!(traces_direct.len(), 1);
    assert_eq!(traces_direct[0].disposition, FlowDisposition::Accepted);
    assert_eq!(traces_direct[0].hops.len(), 2);

    // Case B: Two-hop eBGP without multihop (node1 <-> node3) must NOT establish,
    // even though TCP port 179 is reachable across node2!
    let snap_twohop = build_ebgp_linear_network(true, None, false);
    let dp_twohop = converge(&snap_twohop);
    assert!(
        !has_rib_prefix(&dp_twohop, "node3", DEFAULT_VRF, "198.51.100.0/24"),
        "single-hop eBGP must NOT establish across 2 hops"
    );
    let traces_twohop = TracerouteEngine::new(&dp_twohop).trace(
        &StartLocation::NodeVrf {
            node: "node1".into(),
            vrf: DEFAULT_VRF.into(),
        },
        tcp_bgp_syn_flow("1.0.0.0", "1.0.0.3"),
    );
    assert_eq!(traces_twohop.len(), 1);
    assert_eq!(traces_twohop[0].disposition, FlowDisposition::Accepted);
    assert_eq!(traces_twohop[0].hops.len(), 3);
}

#[test]
fn test_05_ebgp_multihop_success_and_acl_blocking_flow() {
    // Case A: eBGP multihop enabled (TTL 2) -> session establishes across node2.
    let snap_mh = build_ebgp_linear_network(true, Some(2), false);
    let dp_mh = converge(&snap_mh);
    assert!(
        has_rib_prefix_proto(
            &dp_mh,
            "node3",
            DEFAULT_VRF,
            "198.51.100.0/24",
            RouteProtocol::Ebgp
        ),
        "eBGP multihop between node1 and node3 must establish and exchange routes"
    );
    let traces_ok = TracerouteEngine::new(&dp_mh).trace(
        &StartLocation::NodeVrf {
            node: "node1".into(),
            vrf: DEFAULT_VRF.into(),
        },
        tcp_bgp_syn_flow("1.0.0.0", "1.0.0.3"),
    );
    assert_eq!(traces_ok.len(), 1);
    assert_eq!(traces_ok[0].disposition, FlowDisposition::Accepted);
    assert_eq!(traces_ok[0].hops.len(), 3);

    // Case B: Deny-all inbound ACL on node3 blocks TCP/179 at node3 (DeniedIn).
    let snap_acl = build_ebgp_linear_network(true, Some(2), true);
    let dp_acl = converge(&snap_acl);
    let traces_denied = TracerouteEngine::new(&dp_acl).trace(
        &StartLocation::NodeVrf {
            node: "node1".into(),
            vrf: DEFAULT_VRF.into(),
        },
        tcp_bgp_syn_flow("1.0.0.0", "1.0.0.3"),
    );
    assert_eq!(traces_denied.len(), 1);
    assert_eq!(traces_denied[0].disposition, FlowDisposition::DeniedIn);
    assert_eq!(traces_denied[0].hops.len(), 3);
}

// ---------------------------------------------------------------------------
// 6. eBGP auth mismatch & administrative shutdown
// ---------------------------------------------------------------------------

#[test]
fn test_06_ebgp_session_auth_mismatch_and_shutdown() {
    let mut r1 = make_device("r1", Platform::CiscoIos);
    add_iface(&mut r1, "Ethernet0", "10.1.0.1/30");
    add_iface(&mut r1, "Ethernet1", "10.2.0.1/30");
    add_static(&mut r1, "203.0.113.0/24", StaticRouteNextHop::Discard);
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp1.redistribute_static = true;
    add_bgp_neighbor(&mut bgp1, "10.1.0.2", 65002, |n| {
        n.password = Some(SecretValue::new("secret-alpha"));
    });
    add_bgp_neighbor(&mut bgp1, "10.2.0.2", 65003, |n| {
        n.enabled = false;
    });
    r1.routing.bgp_processes.push(bgp1);

    let mut r2 = make_device("r2", Platform::CiscoIos);
    add_iface(&mut r2, "Ethernet0", "10.1.0.2/30");
    let mut bgp2 = BgpProcess::new(65002);
    bgp2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    add_bgp_neighbor(&mut bgp2, "10.1.0.1", 65001, |n| {
        n.password = Some(SecretValue::new("secret-WRONG"));
    });
    r2.routing.bgp_processes.push(bgp2);

    let mut r3 = make_device("r3", Platform::CiscoIos);
    add_iface(&mut r3, "Ethernet0", "10.2.0.2/30");
    let mut bgp3 = BgpProcess::new(65003);
    bgp3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    add_bgp_neighbor(&mut bgp3, "10.2.0.1", 65001, |_| {});
    r3.routing.bgp_processes.push(bgp3);

    let snap = snapshot_from_devices([
        ("r1".into(), Platform::CiscoIos, r1),
        ("r2".into(), Platform::CiscoIos, r2),
        ("r3".into(), Platform::CiscoIos, r3),
    ]);
    let dp = converge(&snap);

    assert!(
        !has_rib_prefix(&dp, "r2", DEFAULT_VRF, "203.0.113.0/24"),
        "mismatched BGP MD5 password must prevent route exchange"
    );
    assert!(
        !has_rib_prefix(&dp, "r3", DEFAULT_VRF, "203.0.113.0/24"),
        "administratively shutdown BGP neighbor must prevent route exchange"
    );

    let compat = BgpSessionCompatibilityQuestion::new().execute(&dp);
    assert!(
        !compat.rows().is_empty(),
        "BgpSessionCompatibilityQuestion should report peer rows"
    );
}

// ---------------------------------------------------------------------------
// 7. L1AsymmetricTest
// ---------------------------------------------------------------------------

#[test]
fn test_07_l1_asymmetric_prunes_redundant_l3_adjacencies() {
    // IP reuse: a1 & a2 both have 10.0.0.1/24; b1 & b2 both have 10.0.0.2/24.
    // Asymmetric L1 topology wires only a1->b1 and a2->b2.
    // L3 topology must contain ONLY a1<->b1 and a2<->b2, never a1<->b2 or a2<->b1.
    let mut a1 = make_device("a1", Platform::AristaEos);
    add_iface(&mut a1, "Ethernet1", "10.0.0.1/24");
    let mut a2 = make_device("a2", Platform::AristaEos);
    add_iface(&mut a2, "Ethernet1", "10.0.0.1/24");
    let mut b1 = make_device("b1", Platform::AristaEos);
    add_iface(&mut b1, "Ethernet1", "10.0.0.2/24");
    let mut b2 = make_device("b2", Platform::AristaEos);
    add_iface(&mut b2, "Ethernet1", "10.0.0.2/24");

    let mut snap = snapshot_from_devices([
        ("a1".into(), Platform::AristaEos, a1),
        ("a2".into(), Platform::AristaEos, a2),
        ("b1".into(), Platform::AristaEos, b1),
        ("b2".into(), Platform::AristaEos, b2),
    ]);
    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("a1", "Ethernet1"),
        NodeInterface::new("b1", "Ethernet1"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("a2", "Ethernet1"),
        NodeInterface::new("b2", "Ethernet1"),
    ));
    snap = snap.with_layer1(l1);

    let topo = snap.synthesize();
    let pairs: BTreeSet<(String, String)> = topo
        .layer3
        .edges()
        .iter()
        .map(|e| (e.node1.node.clone(), e.node2.node.clone()))
        .collect();

    assert!(pairs.contains(&("a1".into(), "b1".into())));
    assert!(pairs.contains(&("b1".into(), "a1".into())));
    assert!(pairs.contains(&("a2".into(), "b2".into())));
    assert!(pairs.contains(&("b2".into(), "a2".into())));
    assert!(
        !pairs.contains(&("a1".into(), "b2".into())),
        "a1 must NOT form L3 adjacency with b2: {pairs:?}"
    );
    assert!(
        !pairs.contains(&("a2".into(), "b1".into())),
        "a2 must NOT form L3 adjacency with b1: {pairs:?}"
    );
    assert_eq!(pairs.len(), 4);

    if let Some(corpus) = find_corpus_dir() {
        let (csnap, _cdp) = load_corpus_rig(
            &corpus,
            "projects/allinone/src/test/resources/org/batfish/e2e/l1/asymmetric",
        );
        let cpairs: BTreeSet<(String, String)> = csnap
            .synthesize()
            .layer3
            .edges()
            .iter()
            .map(|e| (e.node1.node.clone(), e.node2.node.clone()))
            .collect();
        assert_eq!(cpairs.len(), 4);
        assert!(!cpairs.contains(&("a1".into(), "b2".into())));
        assert!(!cpairs.contains(&("a2".into(), "b1".into())));
    }
}

// ---------------------------------------------------------------------------
// 8. Layer2NtcTest (VLAN trunking, L2 broadcast domain & SVI peering)
// ---------------------------------------------------------------------------

#[test]
fn test_08_layer2_vlan_trunk_and_svi_peering() {
    // rtr1 (Vlan10 10.10.0.1/24, trunk Ethernet1 VLAN 10)
    //   <-- L1 --> sw1 (trunk Ethernet1 VLAN 10, trunk Ethernet2 VLAN 10)
    //   <-- L1 --> rtr2 (Vlan10 10.10.0.2/24, trunk Ethernet1 VLAN 10)
    let build = |allow_vlan10_on_sw_e2: bool| -> NetworkSnapshot {
        let mut rtr1 = make_device("rtr1", Platform::AristaEos);
        rtr1.switching_mut().vlans.insert(10, NeutralVlan::new(10));
        let mut e1 = NeutralInterface::new("Ethernet1");
        e1.l2_mut().mode = Some(SwitchportMode::Trunk);
        e1.l2_mut().allowed_vlans.insert(10);
        rtr1.interfaces.insert("Ethernet1".into(), e1);
        add_iface(&mut rtr1, "Vlan10", "10.10.0.1/24");

        let mut sw1 = make_device("sw1", Platform::AristaEos);
        sw1.switching_mut().vlans.insert(10, NeutralVlan::new(10));
        let mut sw_e1 = NeutralInterface::new("Ethernet1");
        sw_e1.l2_mut().mode = Some(SwitchportMode::Trunk);
        sw_e1.l2_mut().allowed_vlans.insert(10);
        sw1.interfaces.insert("Ethernet1".into(), sw_e1);
        let mut sw_e2 = NeutralInterface::new("Ethernet2");
        sw_e2.l2_mut().mode = Some(SwitchportMode::Trunk);
        if allow_vlan10_on_sw_e2 {
            sw_e2.l2_mut().allowed_vlans.insert(10);
        } else {
            sw_e2.l2_mut().allowed_vlans.insert(20);
        }
        sw1.interfaces.insert("Ethernet2".into(), sw_e2);

        let mut rtr2 = make_device("rtr2", Platform::AristaEos);
        rtr2.switching_mut().vlans.insert(10, NeutralVlan::new(10));
        let mut r2_e1 = NeutralInterface::new("Ethernet1");
        r2_e1.l2_mut().mode = Some(SwitchportMode::Trunk);
        r2_e1.l2_mut().allowed_vlans.insert(10);
        rtr2.interfaces.insert("Ethernet1".into(), r2_e1);
        add_iface(&mut rtr2, "Vlan10", "10.10.0.2/24");

        let mut snap = snapshot_from_devices([
            ("rtr1".into(), Platform::AristaEos, rtr1),
            ("sw1".into(), Platform::AristaEos, sw1),
            ("rtr2".into(), Platform::AristaEos, rtr2),
        ]);
        let mut l1 = Layer1Topology::new();
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("rtr1", "Ethernet1"),
            NodeInterface::new("sw1", "Ethernet1"),
        ));
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("sw1", "Ethernet2"),
            NodeInterface::new("rtr2", "Ethernet1"),
        ));
        snap = snap.with_layer1(l1);
        snap
    };

    // With VLAN 10 allowed on both trunks, SVI Vlan10 <-> Vlan10 L3 edge comes up!
    let topo_ok = build(true).synthesize();
    assert!(
        topo_ok.layer3.edges().iter().any(|e| {
            e.node1.node == "rtr1"
                && e.node1.interface == "Vlan10"
                && e.node2.node == "rtr2"
                && e.node2.interface == "Vlan10"
        }),
        "expected SVI L3 adjacency rtr1[Vlan10] <-> rtr2[Vlan10], got: {:?}",
        topo_ok.layer3.edges()
    );

    // With VLAN 10 pruned on sw1:Ethernet2, no L3 edge forms.
    let topo_pruned = build(false).synthesize();
    assert!(
        topo_pruned.layer3.edges().is_empty(),
        "VLAN mismatch must prevent SVI L3 adjacency, got: {:?}",
        topo_pruned.layer3.edges()
    );
}

// ---------------------------------------------------------------------------
// 9. IspModelingTest (ISP synthesis & external reachability)
// ---------------------------------------------------------------------------

#[test]
fn test_09_isp_modeling_and_external_reachability() {
    let mut border = make_device("border1", Platform::CiscoIos);
    add_iface(&mut border, "GigabitEthernet0/0", "192.0.2.1/30");
    add_iface(&mut border, "Loopback0", "10.0.0.1/32");
    add_static(&mut border, "198.51.100.0/24", StaticRouteNextHop::Discard);
    let mut bgp = BgpProcess::new(65001);
    bgp.router_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    bgp.redistribute_static = true;
    add_bgp_neighbor(&mut bgp, "192.0.2.2", 65100, |_| {});
    border.routing.bgp_processes.push(bgp);

    let mut snap = snapshot_from_devices([("border1".into(), Platform::CiscoIos, border)]);
    let isp_cfg = IspConfiguration {
        border_interfaces: vec![BorderInterfaceInfo {
            border_interface: NodeInterfacePair {
                hostname: "border1".to_string(),
                interface: "GigabitEthernet0/0".to_string(),
            },
        }],
        ..IspConfiguration::default()
    };
    let summary = apply_isp_configuration(&mut snap, &isp_cfg);
    assert!(
        summary.isp_nodes.iter().any(|n| n == "isp_65100"),
        "expected synthesized isp_65100, got: {summary:?}"
    );
    assert!(snap.device("isp_65100").is_some());
    assert!(snap.device("internet").is_some());

    let dp = converge(&snap);
    // Border router should learn 0.0.0.0/0 from synthesized ISP via eBGP.
    assert!(
        has_rib_prefix_proto(
            &dp,
            "border1",
            DEFAULT_VRF,
            "0.0.0.0/0",
            RouteProtocol::Ebgp
        ),
        "border1 must learn default route from modeled ISP"
    );
    // External internet destination 8.8.8.8 must traverse isp_65100 -> internet.
    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::NodeVrf {
            node: "border1".into(),
            vrf: DEFAULT_VRF.into(),
        },
        icmp_flow("10.0.0.1", "8.8.8.8"),
    );
    assert!(
        !traces.is_empty(),
        "expected traceroute to external IP 8.8.8.8"
    );
    assert!(
        traces[0].hops.iter().any(|h| h.node == "isp_65100"),
        "trace to 8.8.8.8 must traverse isp_65100, got: {traces:?}"
    );
}

// ---------------------------------------------------------------------------
// 10. BgpAddPathDuplicateTest
// ---------------------------------------------------------------------------

#[test]
fn test_10_bgp_add_path_duplicate_and_multipath() {
    // {as1r1, as1r2} (AS 1) <=> as2border (AS 2) <=> as2leaf (AS 2)
    // Both AS 1 routers originate 10.0.0.0/32. as2border has eBGP multipath +
    // next-hop-self + add-path send to as2leaf.
    let prefix = pfx("10.0.0.0/32");

    let mut as1r1 = make_device("as1r1", Platform::CiscoIos);
    add_iface(&mut as1r1, "Ethernet0", "10.12.1.1/24");
    add_static(&mut as1r1, "10.0.0.0/32", StaticRouteNextHop::Discard);
    let mut b1 = BgpProcess::new(1);
    b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b1.redistribute_static = true;
    add_bgp_neighbor(&mut b1, "10.12.1.2", 2, |_| {});
    as1r1.routing.bgp_processes.push(b1);

    let mut as1r2 = make_device("as1r2", Platform::CiscoIos);
    add_iface(&mut as1r2, "Ethernet0", "10.12.2.1/24");
    add_static(&mut as1r2, "10.0.0.0/32", StaticRouteNextHop::Discard);
    let mut b2 = BgpProcess::new(1);
    b2.router_id = Some(Ipv4Addr::new(1, 1, 1, 2));
    b2.redistribute_static = true;
    add_bgp_neighbor(&mut b2, "10.12.2.2", 2, |_| {});
    as1r2.routing.bgp_processes.push(b2);

    let mut border = make_device("as2border", Platform::CiscoIos);
    add_iface(&mut border, "Ethernet0", "10.12.1.2/24");
    add_iface(&mut border, "Ethernet1", "10.12.2.2/24");
    add_iface(&mut border, "Ethernet2", "10.2.0.1/24");
    let mut bb = BgpProcess::new(2);
    bb.router_id = Some(Ipv4Addr::new(2, 2, 2, 1));
    bb.maximum_paths = Some(4);
    add_bgp_neighbor(&mut bb, "10.12.1.1", 1, |_| {});
    add_bgp_neighbor(&mut bb, "10.12.2.1", 1, |_| {});
    add_bgp_neighbor(&mut bb, "10.2.0.2", 2, |n| {
        n.next_hop_self = true;
        n.add_path_send = true;
    });
    border.routing.bgp_processes.push(bb);

    let mut leaf = make_device("as2leaf", Platform::CiscoIos);
    add_iface(&mut leaf, "Ethernet0", "10.2.0.2/24");
    let mut bl = BgpProcess::new(2);
    bl.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    bl.maximum_paths = Some(4);
    add_bgp_neighbor(&mut bl, "10.2.0.1", 2, |n| {
        n.add_path_receive = true;
    });
    leaf.routing.bgp_processes.push(bl);

    let snap = snapshot_from_devices([
        ("as1r1".into(), Platform::CiscoIos, as1r1),
        ("as1r2".into(), Platform::CiscoIos, as1r2),
        ("as2border".into(), Platform::CiscoIos, border),
        ("as2leaf".into(), Platform::CiscoIos, leaf),
    ]);
    let dp = converge(&snap);

    // as2border must have 2 ECMP routes in BGP multipath RIB and main RIB.
    let border_mp = &dp
        .bgp_multipath_routes("as2border", DEFAULT_VRF)
        .expect("as2border mp")[&prefix];
    assert_eq!(
        border_mp.len(),
        2,
        "as2border should have 2 eBGP ECMP paths"
    );
    let border_rib = dp
        .vrf_rib("as2border", DEFAULT_VRF)
        .expect("as2border rib")
        .routes_for_prefix(prefix)
        .expect("10.0.0.0/32 on as2border");
    assert_eq!(
        border_rib.len(),
        2,
        "as2border main RIB should have 2 ECMP routes"
    );

    // as2leaf must have 1 active route in main RIB (since both paths share next-hop-self 10.2.0.1).
    let leaf_rib = dp
        .vrf_rib("as2leaf", DEFAULT_VRF)
        .expect("as2leaf rib")
        .routes_for_prefix(prefix)
        .expect("10.0.0.0/32 on as2leaf");
    assert_eq!(leaf_rib.len(), 1);
}

// ---------------------------------------------------------------------------
// 11. BgpAddPathNonEcmpBestTest
// ---------------------------------------------------------------------------

#[test]
fn test_11_bgp_add_path_non_ecmp_best() {
    // as2border receives 10.0.0.0/32 from as1r1 (LP=100) and as1r2 (LP=200),
    // preserving external next-hops toward as2leaf (which has static routes to
    // 10.12.1.0/24 and 10.12.2.0/24 via as2border).
    let prefix = pfx("10.0.0.0/32");

    let mut as1r1 = make_device("as1r1", Platform::CiscoIos);
    add_iface(&mut as1r1, "Ethernet0", "10.12.1.1/24");
    add_static(&mut as1r1, "10.0.0.0/32", StaticRouteNextHop::Discard);
    let mut b1 = BgpProcess::new(1);
    b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b1.redistribute_static = true;
    add_bgp_neighbor(&mut b1, "10.12.1.2", 2, |_| {});
    as1r1.routing.bgp_processes.push(b1);

    let mut as1r2 = make_device("as1r2", Platform::CiscoIos);
    add_iface(&mut as1r2, "Ethernet0", "10.12.2.1/24");
    add_static(&mut as1r2, "10.0.0.0/32", StaticRouteNextHop::Discard);
    let mut b2 = BgpProcess::new(1);
    b2.router_id = Some(Ipv4Addr::new(1, 1, 1, 2));
    b2.redistribute_static = true;
    add_bgp_neighbor(&mut b2, "10.12.2.2", 2, |_| {});
    as1r2.routing.bgp_processes.push(b2);

    let mut border = make_device("as2border", Platform::CiscoIos);
    add_iface(&mut border, "Ethernet0", "10.12.1.2/24");
    add_iface(&mut border, "Ethernet1", "10.12.2.2/24");
    add_iface(&mut border, "Ethernet2", "10.2.0.1/24");
    let mut hi_lp = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    hi_lp.set_local_preference = Some(200);
    border.policy_mut().route_policies.insert(
        "HI_LP".into(),
        RoutePolicy {
            name: "HI_LP".into(),
            statements: vec![hi_lp],
        },
    );
    let mut bb = BgpProcess::new(2);
    bb.router_id = Some(Ipv4Addr::new(2, 2, 2, 1));
    bb.maximum_paths = Some(4);
    add_bgp_neighbor(&mut bb, "10.12.1.1", 1, |_| {});
    add_bgp_neighbor(&mut bb, "10.12.2.1", 1, |n| {
        n.import_policy = Some("HI_LP".into());
    });
    add_bgp_neighbor(&mut bb, "10.2.0.2", 2, |n| {
        n.add_path_send = true;
    });
    border.routing.bgp_processes.push(bb);

    let mut leaf = make_device("as2leaf", Platform::CiscoIos);
    add_iface(&mut leaf, "Ethernet0", "10.2.0.2/24");
    add_static(
        &mut leaf,
        "10.12.1.0/24",
        StaticRouteNextHop::Ip {
            address: ip4("10.2.0.1"),
        },
    );
    add_static(
        &mut leaf,
        "10.12.2.0/24",
        StaticRouteNextHop::Ip {
            address: ip4("10.2.0.1"),
        },
    );
    let mut bl = BgpProcess::new(2);
    bl.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    bl.maximum_paths = Some(4);
    add_bgp_neighbor(&mut bl, "10.2.0.1", 2, |n| {
        n.add_path_receive = true;
    });
    leaf.routing.bgp_processes.push(bl);

    let snap = snapshot_from_devices([
        ("as1r1".into(), Platform::CiscoIos, as1r1),
        ("as1r2".into(), Platform::CiscoIos, as1r2),
        ("as2border".into(), Platform::CiscoIos, border),
        ("as2leaf".into(), Platform::CiscoIos, leaf),
    ]);
    let dp = converge(&snap);

    // as2border picks 10.12.2.1 (LP 200) and keeps 10.12.1.1 as backup.
    let border_best = &dp.bgp_routes("as2border", DEFAULT_VRF).expect("border bgp")[&prefix];
    assert_eq!(border_best.next_hop, ip4("10.12.2.1"));
    assert_eq!(border_best.local_preference, 200);
    let border_all = &dp
        .backup_bgp_routes("as2border", DEFAULT_VRF)
        .expect("border backups")[&prefix];
    assert!(border_all.iter().any(|r| r.next_hop == ip4("10.12.1.1")));

    // as2leaf selects 10.12.2.1 as best.
    let leaf_best = &dp.bgp_routes("as2leaf", DEFAULT_VRF).expect("leaf bgp")[&prefix];
    assert_eq!(leaf_best.next_hop, ip4("10.12.2.1"));
}

// ---------------------------------------------------------------------------
// 12. BgpAddPathUniqueNextHopTest
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
#[test]
fn test_12_bgp_add_path_unique_next_hop_via_rr() {
    // {as1r1, as1r2} <=> as2border1 \
    //                                as2rr <=> as2leaf
    //          as1r3 <=> as2border2 /
    // as2rr reflects 2 unique next-hops (10.0.2.1 and 10.0.2.2) to as2leaf via Add-Path.
    let prefix = pfx("10.0.0.0/32");

    let make_as1 = |name: &str, rid: Ipv4Addr, local_cidr: &str, peer_ip: &str| {
        let mut c = make_device(name, Platform::CiscoIos);
        add_iface(&mut c, "Ethernet0", local_cidr);
        add_static(&mut c, "10.0.0.0/32", StaticRouteNextHop::Discard);
        let mut b = BgpProcess::new(1);
        b.router_id = Some(rid);
        b.redistribute_static = true;
        add_bgp_neighbor(&mut b, peer_ip, 2, |_| {});
        c.routing.bgp_processes.push(b);
        c
    };

    let as1r1 = make_as1(
        "as1r1",
        Ipv4Addr::new(1, 1, 1, 1),
        "10.12.1.1/24",
        "10.12.1.2",
    );
    let as1r2 = make_as1(
        "as1r2",
        Ipv4Addr::new(1, 1, 1, 2),
        "10.12.2.1/24",
        "10.12.2.2",
    );
    let as1r3 = make_as1(
        "as1r3",
        Ipv4Addr::new(1, 1, 1, 3),
        "10.12.3.1/24",
        "10.12.3.2",
    );

    let mut bdr1 = make_device("as2border1", Platform::CiscoIos);
    add_iface(&mut bdr1, "Ethernet0", "10.12.1.2/24");
    add_iface(&mut bdr1, "Ethernet1", "10.12.2.2/24");
    add_iface(&mut bdr1, "Ethernet2", "10.0.2.1/24");
    let mut bb1 = BgpProcess::new(2);
    bb1.router_id = Some(Ipv4Addr::new(2, 2, 1, 1));
    bb1.maximum_paths = Some(4);
    add_bgp_neighbor(&mut bb1, "10.12.1.1", 1, |_| {});
    add_bgp_neighbor(&mut bb1, "10.12.2.1", 1, |_| {});
    add_bgp_neighbor(&mut bb1, "10.0.2.10", 2, |n| {
        n.next_hop_self = true;
        n.add_path_send = true;
    });
    bdr1.routing.bgp_processes.push(bb1);

    let mut bdr2 = make_device("as2border2", Platform::CiscoIos);
    add_iface(&mut bdr2, "Ethernet0", "10.12.3.2/24");
    add_iface(&mut bdr2, "Ethernet1", "10.0.2.2/24");
    let mut bb2 = BgpProcess::new(2);
    bb2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    add_bgp_neighbor(&mut bb2, "10.12.3.1", 1, |_| {});
    add_bgp_neighbor(&mut bb2, "10.0.2.10", 2, |n| {
        n.next_hop_self = true;
        n.add_path_send = true;
    });
    bdr2.routing.bgp_processes.push(bb2);

    let mut rr = make_device("as2rr", Platform::CiscoIos);
    add_iface(&mut rr, "Ethernet0", "10.0.2.10/24");
    add_iface(&mut rr, "Ethernet1", "10.0.3.1/24");
    let mut brr = BgpProcess::new(2);
    brr.router_id = Some(Ipv4Addr::new(2, 2, 0, 10));
    brr.maximum_paths = Some(4);
    add_bgp_neighbor(&mut brr, "10.0.2.1", 2, |n| {
        n.route_reflector_client = true;
        n.add_path_receive = true;
    });
    add_bgp_neighbor(&mut brr, "10.0.2.2", 2, |n| {
        n.route_reflector_client = true;
        n.add_path_receive = true;
    });
    add_bgp_neighbor(&mut brr, "10.0.3.2", 2, |n| {
        n.route_reflector_client = true;
        n.add_path_send = true;
    });
    rr.routing.bgp_processes.push(brr);

    let mut leaf = make_device("as2leaf", Platform::CiscoIos);
    add_iface(&mut leaf, "Ethernet0", "10.0.3.2/24");
    add_static(
        &mut leaf,
        "10.0.2.0/24",
        StaticRouteNextHop::Ip {
            address: ip4("10.0.3.1"),
        },
    );
    let mut bl = BgpProcess::new(2);
    bl.router_id = Some(Ipv4Addr::new(2, 2, 3, 2));
    bl.maximum_paths = Some(4);
    add_bgp_neighbor(&mut bl, "10.0.3.1", 2, |n| {
        n.add_path_receive = true;
    });
    leaf.routing.bgp_processes.push(bl);

    let snap = snapshot_from_devices([
        ("as1r1".into(), Platform::CiscoIos, as1r1),
        ("as1r2".into(), Platform::CiscoIos, as1r2),
        ("as1r3".into(), Platform::CiscoIos, as1r3),
        ("as2border1".into(), Platform::CiscoIos, bdr1),
        ("as2border2".into(), Platform::CiscoIos, bdr2),
        ("as2rr".into(), Platform::CiscoIos, rr),
        ("as2leaf".into(), Platform::CiscoIos, leaf),
    ]);
    let dp = converge(&snap);

    let rr_mp = &dp
        .bgp_multipath_routes("as2rr", DEFAULT_VRF)
        .expect("as2rr mp")[&prefix];
    let rr_nhs: BTreeSet<IpAddr> = rr_mp.iter().map(|r| r.next_hop).collect();
    assert_eq!(
        rr_nhs,
        BTreeSet::from([ip4("10.0.2.1"), ip4("10.0.2.2")]),
        "as2rr must have 2 unique next-hops"
    );

    let leaf_mp = &dp
        .bgp_multipath_routes("as2leaf", DEFAULT_VRF)
        .expect("as2leaf mp")[&prefix];
    let leaf_nhs: BTreeSet<IpAddr> = leaf_mp.iter().map(|r| r.next_hop).collect();
    assert_eq!(
        leaf_nhs,
        BTreeSet::from([ip4("10.0.2.1"), ip4("10.0.2.2")]),
        "as2leaf must receive both unique next-hops via Add-Path from as2rr"
    );
}

// ---------------------------------------------------------------------------
// 13. BgpNextHopUnchangedTest (eBGP overwrite vs iBGP preserve vs next-hop-self)
// ---------------------------------------------------------------------------

#[test]
fn test_13_bgp_next_hop_ebgp_overwrite_vs_ibgp_preserve_and_nhs() {
    let prefix = pfx("23.23.23.0/24");

    let build = |ebgp: bool, next_hop_self: bool| -> Dataplane {
        let (as1, as2, as3) = if ebgp { (1, 2, 3) } else { (1, 1, 1) };

        let mut r1 = make_device("r1", Platform::CiscoIos);
        add_iface(&mut r1, "r1_r2", "2.2.2.2/24");
        add_static(&mut r1, "23.23.23.0/24", StaticRouteNextHop::Discard);
        let mut b1 = BgpProcess::new(as1);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        b1.redistribute_static = true;
        add_bgp_neighbor(&mut b1, "2.2.2.3", as2, |_| {});
        r1.routing.bgp_processes.push(b1);

        let mut r2 = make_device("r2", Platform::CiscoIos);
        add_iface(&mut r2, "r2_r1", "2.2.2.3/24");
        add_iface(&mut r2, "r2_r3", "3.3.3.3/24");
        let mut b2 = BgpProcess::new(as2);
        b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        add_bgp_neighbor(&mut b2, "2.2.2.2", as1, |_| {});
        add_bgp_neighbor(&mut b2, "3.3.3.4", as3, |n| {
            n.route_reflector_client = !ebgp;
            n.next_hop_self = next_hop_self;
        });
        r2.routing.bgp_processes.push(b2);

        let mut r3 = make_device("r3", Platform::CiscoIos);
        add_iface(&mut r3, "r3_r2", "3.3.3.4/24");
        add_static(
            &mut r3,
            "2.2.2.0/24",
            StaticRouteNextHop::Ip {
                address: ip4("3.3.3.3"),
            },
        );
        let mut b3 = BgpProcess::new(as3);
        b3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
        add_bgp_neighbor(&mut b3, "3.3.3.3", as2, |_| {});
        r3.routing.bgp_processes.push(b3);

        let snap = snapshot_from_devices([
            ("r1".into(), Platform::CiscoIos, r1),
            ("r2".into(), Platform::CiscoIos, r2),
            ("r3".into(), Platform::CiscoIos, r3),
        ]);
        converge(&snap)
    };

    // eBGP default: r2 overwrites next-hop to 3.3.3.3 for r3.
    let dp_ebgp = build(true, false);
    assert_eq!(
        dp_ebgp.bgp_routes("r2", DEFAULT_VRF).expect("r2")[&prefix].next_hop,
        ip4("2.2.2.2")
    );
    assert_eq!(
        dp_ebgp.bgp_routes("r3", DEFAULT_VRF).expect("r3")[&prefix].next_hop,
        ip4("3.3.3.3")
    );

    // iBGP reflected without next-hop-self: r2 preserves r1's next-hop 2.2.2.2!
    let dp_ibgp_preserve = build(false, false);
    assert_eq!(
        dp_ibgp_preserve.bgp_routes("r3", DEFAULT_VRF).expect("r3")[&prefix].next_hop,
        ip4("2.2.2.2")
    );

    // iBGP with next-hop-self: r2 rewrites next-hop to 3.3.3.3.
    let dp_ibgp_nhs = build(false, true);
    assert_eq!(
        dp_ibgp_nhs.bgp_routes("r3", DEFAULT_VRF).expect("r3")[&prefix].next_hop,
        ip4("3.3.3.3")
    );
}

// ---------------------------------------------------------------------------
// 14. BgpLocalPrefEbgpTest (RFC 4271 non-transitive local-pref reset)
// ---------------------------------------------------------------------------

#[test]
fn test_14_bgp_local_pref_reset_across_ebgp() {
    // R1 (AS 400) advertises 100.0.0.0/8 to R2 (AS 512) with an outbound
    // route-map setting local-preference 50. Local-pref is non-transitive
    // across eBGP, so R2 MUST install it with DEFAULT_BGP_LOCAL_PREFERENCE (100).
    let prefix = pfx("100.0.0.0/8");

    let mut r1 = make_device("r1", Platform::CiscoIos);
    add_iface(&mut r1, "Ethernet0", "10.0.0.1/30");
    add_static(&mut r1, "100.0.0.0/8", StaticRouteNextHop::Discard);
    let mut set_lp50 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    set_lp50.set_local_preference = Some(50);
    r1.policy_mut().route_policies.insert(
        "SET_LP_50".into(),
        RoutePolicy {
            name: "SET_LP_50".into(),
            statements: vec![set_lp50],
        },
    );
    let mut b1 = BgpProcess::new(400);
    b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b1.redistribute_static = true;
    add_bgp_neighbor(&mut b1, "10.0.0.2", 512, |n| {
        n.export_policy = Some("SET_LP_50".into());
    });
    r1.routing.bgp_processes.push(b1);

    let mut r2 = make_device("r2", Platform::CiscoIos);
    add_iface(&mut r2, "Ethernet0", "10.0.0.2/30");
    let mut b2 = BgpProcess::new(512);
    b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    add_bgp_neighbor(&mut b2, "10.0.0.1", 400, |_| {});
    r2.routing.bgp_processes.push(b2);

    let snap = snapshot_from_devices([
        ("r1".into(), Platform::CiscoIos, r1),
        ("r2".into(), Platform::CiscoIos, r2),
    ]);
    let dp = converge(&snap);

    let r2_route = &dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp")[&prefix];
    assert_eq!(
        r2_route.local_preference, DEFAULT_BGP_LOCAL_PREFERENCE,
        "eBGP export local-preference must NOT leak across AS boundary"
    );

    if let Some(corpus) = find_corpus_dir() {
        let (_csnap, cdp) = load_corpus_rig(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-local-pref-ebgp",
        );
        let cr2 = &cdp.bgp_routes("r2", DEFAULT_VRF).expect("corpus r2 bgp")[&prefix];
        assert_eq!(cr2.local_preference, DEFAULT_BGP_LOCAL_PREFERENCE);
    }
}

// ---------------------------------------------------------------------------
// 15. RouteReflectionTest & ReceivedFromRouteReflectorTest (RFC 4456 matrix)
// ---------------------------------------------------------------------------

#[test]
fn test_15_bgp_route_reflector_client_vs_non_client_split_horizon() {
    // Hub-and-spoke iBGP (AS 65000) around `rr`:
    // - c1, c2 are route-reflector-clients (originate 10.1.0.0/24, 10.2.0.0/24)
    // - nc1, nc2 are non-clients (originate 10.3.0.0/24, 10.4.0.0/24)
    // RFC 4456 reflection matrix:
    //   c1  -> rr -> c2  (YES)
    //   c1  -> rr -> nc1 (YES)
    //   nc1 -> rr -> c1  (YES)
    //   nc1 -> rr -> nc2 (NO - iBGP split-horizon!)
    let mut rr = make_device("rr", Platform::CiscoIos);
    add_iface(&mut rr, "Ethernet1", "172.16.1.1/30");
    add_iface(&mut rr, "Ethernet2", "172.16.2.1/30");
    add_iface(&mut rr, "Ethernet3", "172.16.3.1/30");
    add_iface(&mut rr, "Ethernet4", "172.16.4.1/30");
    let mut brr = BgpProcess::new(65000);
    brr.router_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    for (peer, is_client) in [
        ("172.16.1.2", true),
        ("172.16.2.2", true),
        ("172.16.3.2", false),
        ("172.16.4.2", false),
    ] {
        add_bgp_neighbor(&mut brr, peer, 65000, |n| {
            n.route_reflector_client = is_client;
            n.next_hop_self = true;
        });
    }
    rr.routing.bgp_processes.push(brr);

    let make_spoke = |name: &str, rid: u8, cidr: &str, rr_ip: &str, orig_pfx: &str| {
        let mut c = make_device(name, Platform::CiscoIos);
        add_iface(&mut c, "Ethernet0", cidr);
        add_static(&mut c, orig_pfx, StaticRouteNextHop::Discard);
        let mut b = BgpProcess::new(65000);
        b.router_id = Some(Ipv4Addr::new(10, 0, 0, rid));
        b.redistribute_static = true;
        add_bgp_neighbor(&mut b, rr_ip, 65000, |_| {});
        c.routing.bgp_processes.push(b);
        c
    };

    let c1 = make_spoke("c1", 1, "172.16.1.2/30", "172.16.1.1", "10.1.0.0/24");
    let c2 = make_spoke("c2", 2, "172.16.2.2/30", "172.16.2.1", "10.2.0.0/24");
    let nc1 = make_spoke("nc1", 3, "172.16.3.2/30", "172.16.3.1", "10.3.0.0/24");
    let nc2 = make_spoke("nc2", 4, "172.16.4.2/30", "172.16.4.1", "10.4.0.0/24");

    let snap = snapshot_from_devices([
        ("rr".into(), Platform::CiscoIos, rr),
        ("c1".into(), Platform::CiscoIos, c1),
        ("c2".into(), Platform::CiscoIos, c2),
        ("nc1".into(), Platform::CiscoIos, nc1),
        ("nc2".into(), Platform::CiscoIos, nc2),
    ]);
    let dp = converge(&snap);

    // Client-to-client reflection: c2 learns c1's prefix.
    assert!(has_rib_prefix_proto(
        &dp,
        "c2",
        DEFAULT_VRF,
        "10.1.0.0/24",
        RouteProtocol::Ibgp
    ));
    // Client-to-non-client reflection: nc1 learns c1's prefix.
    assert!(has_rib_prefix_proto(
        &dp,
        "nc1",
        DEFAULT_VRF,
        "10.1.0.0/24",
        RouteProtocol::Ibgp
    ));
    // Non-client-to-client reflection: c1 learns nc1's prefix.
    assert!(has_rib_prefix_proto(
        &dp,
        "c1",
        DEFAULT_VRF,
        "10.3.0.0/24",
        RouteProtocol::Ibgp
    ));
    // Non-client-to-non-client split horizon: nc2 MUST NOT learn nc1's prefix!
    assert!(
        !has_rib_prefix(&dp, "nc2", DEFAULT_VRF, "10.3.0.0/24"),
        "RR must NOT reflect non-client route to another non-client"
    );
    assert!(
        !has_rib_prefix(&dp, "nc1", DEFAULT_VRF, "10.4.0.0/24"),
        "RR must NOT reflect non-client route to another non-client"
    );
}

// ---------------------------------------------------------------------------
// 16. RouteReflectionTest (Dual-RR loop prevention & convergence)
// ---------------------------------------------------------------------------

#[test]
fn test_16_bgp_dual_route_reflector_loop_prevention() {
    // client1 -- rr1 -- rr2 -- client2 (all AS 65000)
    // Both RRs peer with each other and reflect to their respective clients.
    // Must converge cleanly with zero oscillation and full reachability.
    let mut c1 = make_device("client1", Platform::CiscoIos);
    add_iface(&mut c1, "Ethernet0", "10.0.1.2/30");
    add_static(&mut c1, "192.168.1.0/24", StaticRouteNextHop::Discard);
    let mut bc1 = BgpProcess::new(65000);
    bc1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bc1.redistribute_static = true;
    add_bgp_neighbor(&mut bc1, "10.0.1.1", 65000, |_| {});
    c1.routing.bgp_processes.push(bc1);

    let mut rr1 = make_device("rr1", Platform::CiscoIos);
    add_iface(&mut rr1, "Ethernet0", "10.0.1.1/30");
    add_iface(&mut rr1, "Ethernet1", "10.0.12.1/30");
    let mut brr1 = BgpProcess::new(65000);
    brr1.router_id = Some(Ipv4Addr::new(2, 2, 2, 1));
    add_bgp_neighbor(&mut brr1, "10.0.1.2", 65000, |n| {
        n.route_reflector_client = true;
        n.next_hop_self = true;
    });
    add_bgp_neighbor(&mut brr1, "10.0.12.2", 65000, |n| {
        n.next_hop_self = true;
    });
    rr1.routing.bgp_processes.push(brr1);

    let mut rr2 = make_device("rr2", Platform::CiscoIos);
    add_iface(&mut rr2, "Ethernet0", "10.0.12.2/30");
    add_iface(&mut rr2, "Ethernet1", "10.0.2.1/30");
    let mut brr2 = BgpProcess::new(65000);
    brr2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    add_bgp_neighbor(&mut brr2, "10.0.12.1", 65000, |n| {
        n.next_hop_self = true;
    });
    add_bgp_neighbor(&mut brr2, "10.0.2.2", 65000, |n| {
        n.route_reflector_client = true;
        n.next_hop_self = true;
    });
    rr2.routing.bgp_processes.push(brr2);

    let mut c2 = make_device("client2", Platform::CiscoIos);
    add_iface(&mut c2, "Ethernet0", "10.0.2.2/30");
    add_static(&mut c2, "192.168.2.0/24", StaticRouteNextHop::Discard);
    let mut bc2 = BgpProcess::new(65000);
    bc2.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    bc2.redistribute_static = true;
    add_bgp_neighbor(&mut bc2, "10.0.2.1", 65000, |_| {});
    c2.routing.bgp_processes.push(bc2);

    let snap = snapshot_from_devices([
        ("client1".into(), Platform::CiscoIos, c1),
        ("rr1".into(), Platform::CiscoIos, rr1),
        ("rr2".into(), Platform::CiscoIos, rr2),
        ("client2".into(), Platform::CiscoIos, c2),
    ]);
    let dp = converge(&snap);

    assert!(has_rib_prefix_proto(
        &dp,
        "client2",
        DEFAULT_VRF,
        "192.168.1.0/24",
        RouteProtocol::Ibgp
    ));
    assert!(has_rib_prefix_proto(
        &dp,
        "client1",
        DEFAULT_VRF,
        "192.168.2.0/24",
        RouteProtocol::Ibgp
    ));
}

// ---------------------------------------------------------------------------
// 17. TrackTest & DataplaneTrackEvaluatorTest
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
#[test]
fn test_17_track_interface_route_reachability_and_sla_override() {
    // Mirrors upstream TrackTest:
    // - Ethernet1/2 UP with 10.2.0.1/24
    // - Ethernet1/3 SHUTDOWN with 10.3.0.1/24
    // Tracked static routes:
    //   10.0.2.0/24 tracks route 10.2.0.0/24 -> INSTALLED
    //   10.0.3.0/24 tracks interface Ethernet1/2 -> INSTALLED
    //   10.0.5.0/24 tracks route 10.3.0.0/24 -> NOT installed (iface down)
    //   10.0.6.0/24 tracks interface Ethernet1/3 -> NOT installed (iface down)
    //   10.0.7.0/24 tracks IP SLA 100 -> controlled by TrackEvaluator override!
    let mut r1 = make_device("r1", Platform::CiscoNxos);
    add_iface(&mut r1, "Ethernet1/2", "10.2.0.1/24");
    let mut down_if = NeutralInterface::new("Ethernet1/3");
    down_if.enabled = Some(false);
    down_if.l3_mut().ipv4_addresses.push(pfx4("10.3.0.1/24"));
    r1.interfaces.insert("Ethernet1/3".into(), down_if);

    r1.routing.track_objects.insert(
        2,
        TrackObject::new(
            2,
            TrackKind::IpRouteReachability {
                prefix: pfx("10.2.0.0/24"),
                vrf: None,
            },
        ),
    );
    r1.routing.track_objects.insert(
        3,
        TrackObject::new(
            3,
            TrackKind::InterfaceLineProtocol {
                interface: "Ethernet1/2".into(),
            },
        ),
    );
    r1.routing.track_objects.insert(
        5,
        TrackObject::new(
            5,
            TrackKind::IpRouteReachability {
                prefix: pfx("10.3.0.0/24"),
                vrf: None,
            },
        ),
    );
    r1.routing.track_objects.insert(
        6,
        TrackObject::new(
            6,
            TrackKind::InterfaceLineProtocol {
                interface: "Ethernet1/3".into(),
            },
        ),
    );
    r1.routing.track_objects.insert(
        7,
        TrackObject::new(
            7,
            TrackKind::IpSlaReachability {
                sla_id: 100,
                target: Some(ip4("192.0.2.1")),
            },
        ),
    );

    for (dst, tid) in [
        ("10.0.2.0/24", 2),
        ("10.0.3.0/24", 3),
        ("10.0.5.0/24", 5),
        ("10.0.6.0/24", 6),
        ("10.0.7.0/24", 7),
    ] {
        r1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: pfx(dst),
            next_hop: StaticRouteNextHop::Discard,
            admin_distance: Some(1),
            tag: None,
            track_id: Some(tid),
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }

    let snap = snapshot_from_devices([("r1".into(), Platform::CiscoNxos, r1)]);

    // Default evaluator (SLA 100 default_up = true).
    let dp_up = converge(&snap);
    assert!(has_rib_prefix_proto(
        &dp_up,
        "r1",
        DEFAULT_VRF,
        "10.0.2.0/24",
        RouteProtocol::Static
    ));
    assert!(has_rib_prefix_proto(
        &dp_up,
        "r1",
        DEFAULT_VRF,
        "10.0.3.0/24",
        RouteProtocol::Static
    ));
    assert!(!has_rib_prefix(&dp_up, "r1", DEFAULT_VRF, "10.0.5.0/24"));
    assert!(!has_rib_prefix(&dp_up, "r1", DEFAULT_VRF, "10.0.6.0/24"));
    assert!(has_rib_prefix_proto(
        &dp_up,
        "r1",
        DEFAULT_VRF,
        "10.0.7.0/24",
        RouteProtocol::Static
    ));

    // Override track 7 to DOWN -> 10.0.7.0/24 must disappear!
    let tracks_down = TrackEvaluator::new().with_override(7, false);
    let dp_down = Dataplane::from_snapshot_with_tracks(&snap, &tracks_down);
    assert!(!has_rib_prefix(&dp_down, "r1", DEFAULT_VRF, "10.0.7.0/24"));
    assert!(has_rib_prefix_proto(
        &dp_down,
        "r1",
        DEFAULT_VRF,
        "10.0.3.0/24",
        RouteProtocol::Static
    ));
}

// ---------------------------------------------------------------------------
// 18. PbrWithTracerouteTest (PBR next-hop override, drop, and FIB fallback)
// ---------------------------------------------------------------------------

#[test]
fn test_18_pbr_next_hop_override_drop_and_fib_fallback() {
    let build_pbr_box = || {
        let mut c1 = make_device("c1", Platform::CiscoNxos);
        add_iface(&mut c1, "ingress", "3.3.3.1/24");
        add_iface(&mut c1, "exitPBR", "2.2.2.1/24");
        add_iface(&mut c1, "exitRegular", "1.1.1.1/24");

        c1.security_mut().ipv4_acls.insert(
            "MATCH_PBR".into(),
            acl_permit_dst("MATCH_PBR", "1.1.1.250/32"),
        );
        c1.security_mut().ipv4_acls.insert(
            "MATCH_DROP".into(),
            acl_permit_dst("MATCH_DROP", "1.1.1.200/32"),
        );

        let mut pbr = PbrPolicy::new("PBR");
        pbr.entries.push(PbrEntry {
            sequence: Some(10),
            match_acl: Some("MATCH_PBR".into()),
            set_next_hop: Some(ip4("2.2.2.2")),
            set_next_vrf: None,
            drop: false,
        });
        pbr.entries.push(PbrEntry {
            sequence: Some(20),
            match_acl: Some("MATCH_DROP".into()),
            set_next_hop: None,
            set_next_vrf: None,
            drop: true,
        });
        c1.overlays_mut().pbr_policies.insert("PBR".into(), pbr);
        c1.interfaces
            .get_mut("ingress")
            .expect("ingress")
            .security_mut()
            .pbr_policy = Some("PBR".into());
        c1
    };

    let start = StartLocation::Interface {
        node: "c1".into(),
        interface: "ingress".into(),
    };

    // Case 1: With `acceptor` owning 2.2.2.2/24 + Loopback 1.1.1.250/32:
    // - 1.1.1.250 matches PBR entry 10 -> steered out `exitPBR` to `acceptor` (Accepted)!
    // - 1.1.1.200 matches PBR entry 20 -> dropped (NullRouted / DeniedIn)!
    // - 1.1.1.100 does not match PBR -> falls back to regular FIB out `exitRegular`!
    let mut acceptor = make_device("acceptor", Platform::CiscoIos);
    add_iface(&mut acceptor, "ToPBRbox", "2.2.2.2/24");
    add_iface(&mut acceptor, "Loopback0", "1.1.1.250/32");
    let snap_acc = snapshot_from_devices([
        ("c1".into(), Platform::CiscoNxos, build_pbr_box()),
        ("acceptor".into(), Platform::CiscoIos, acceptor),
    ]);
    let dp_acc = converge(&snap_acc);
    let eng_acc = TracerouteEngine::new(&dp_acc);

    let t_acc = eng_acc.trace(&start, icmp_flow("3.3.3.99", "1.1.1.250"));
    assert_eq!(t_acc.len(), 1);
    assert_eq!(t_acc[0].disposition, FlowDisposition::Accepted);
    assert_eq!(
        t_acc[0].hops.last().map(|h| h.node.as_str()),
        Some("acceptor")
    );
    assert!(
        t_acc[0].hops[0].steps.iter().any(|s| matches!(
            s,
            TraceHopStep::Transmitted { egress_iface, .. } if egress_iface == "exitPBR"
        )),
        "PBR override must transmit out exitPBR toward acceptor, got: {t_acc:?}"
    );

    let t_fallback = eng_acc.trace(&start, icmp_flow("3.3.3.99", "1.1.1.100"));
    assert_eq!(t_fallback.len(), 1);
    assert_eq!(
        t_fallback[0].disposition,
        FlowDisposition::DeliveredToSubnet
    );
    assert_eq!(
        last_egress_iface(&t_fallback[0]),
        Some("exitRegular"),
        "unmatched flow must fall back to regular FIB out exitRegular"
    );

    let t_drop = eng_acc.trace(&start, icmp_flow("3.3.3.99", "1.1.1.200"));
    assert_eq!(t_drop.len(), 1);
    assert!(
        matches!(
            t_drop[0].disposition,
            FlowDisposition::NullRouted | FlowDisposition::DeniedIn
        ),
        "PBR drop entry must drop 1.1.1.200, got: {t_drop:?}"
    );

    // Case 2: Standalone c1 (next-hop 2.2.2.2 has no reachable L3 peer):
    // PBR gracefully falls back to regular FIB out `exitRegular`.
    let snap_solo = snapshot_from_devices([("c1".into(), Platform::CiscoNxos, build_pbr_box())]);
    let dp_solo = converge(&snap_solo);
    let t_solo = TracerouteEngine::new(&dp_solo).trace(&start, icmp_flow("3.3.3.99", "1.1.1.250"));
    assert_eq!(t_solo.len(), 1);
    assert_eq!(t_solo[0].disposition, FlowDisposition::DeliveredToSubnet);
    assert_eq!(last_egress_iface(&t_solo[0]), Some("exitRegular"));
}

// ---------------------------------------------------------------------------
// 19. TracerouteEngineTest#testAcceptVrf (strict VRF isolation)
// ---------------------------------------------------------------------------

#[test]
fn test_19_traceroute_vrf_isolation_and_no_route() {
    let mut r = make_device("r1", Platform::CiscoIos);
    for v in ["vrf1", "vrf2"] {
        r.vrfs.insert(
            v.into(),
            NeutralVrf {
                name: v.into(),
                ..NeutralVrf::default()
            },
        );
    }
    add_iface_in_vrf(&mut r, "Ethernet1", "vrf1", "1.1.1.1/24");
    add_iface_in_vrf(&mut r, "Ethernet2", "vrf2", "2.2.2.2/24");
    add_iface_in_vrf(&mut r, "Ethernet3", "vrf2", "3.3.3.3/24");

    let snap = snapshot_from_devices([("r1".into(), Platform::CiscoIos, r)]);
    let dp = converge(&snap);
    let engine = TracerouteEngine::new(&dp);

    // dst=3.3.3.3 entering vrf1 -> NoRoute (strict VRF isolation).
    let t_vrf1 = engine.trace(
        &StartLocation::Interface {
            node: "r1".into(),
            interface: "Ethernet1".into(),
        },
        icmp_flow("1.1.1.99", "3.3.3.3"),
    );
    assert_eq!(t_vrf1.len(), 1);
    assert_eq!(t_vrf1[0].disposition, FlowDisposition::NoRoute);

    // dst=3.3.3.3 entering vrf2 -> Accepted.
    let t_vrf2 = engine.trace(
        &StartLocation::Interface {
            node: "r1".into(),
            interface: "Ethernet2".into(),
        },
        icmp_flow("2.2.2.99", "3.3.3.3"),
    );
    assert_eq!(t_vrf2.len(), 1);
    assert_eq!(t_vrf2[0].disposition, FlowDisposition::Accepted);
}

// ---------------------------------------------------------------------------
// 20. FlowTracerTest & TracerouteEngineTest (blackhole, loop, ECMP diamond)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
#[test]
fn test_20_traceroute_blackhole_loop_and_ecmp_diamond() {
    // Part A: Blackhole & Forwarding Loop
    let mut r1 = make_device("r1", Platform::CiscoIos);
    add_iface(&mut r1, "Ethernet0", "10.0.0.1/30");
    add_static(&mut r1, "192.0.2.0/24", StaticRouteNextHop::Discard);
    add_static(
        &mut r1,
        "198.51.100.0/24",
        StaticRouteNextHop::Ip {
            address: ip4("10.0.0.2"),
        },
    );

    let mut r2 = make_device("r2", Platform::CiscoIos);
    add_iface(&mut r2, "Ethernet0", "10.0.0.2/30");
    add_static(
        &mut r2,
        "198.51.100.0/24",
        StaticRouteNextHop::Ip {
            address: ip4("10.0.0.1"),
        },
    );

    let snap_bl = snapshot_from_devices([
        ("r1".into(), Platform::CiscoIos, r1),
        ("r2".into(), Platform::CiscoIos, r2),
    ]);
    let dp_bl = converge(&snap_bl);
    let eng_bl = TracerouteEngine::new(&dp_bl);

    let t_null = eng_bl.trace(
        &StartLocation::NodeVrf {
            node: "r1".into(),
            vrf: DEFAULT_VRF.into(),
        },
        icmp_flow("10.0.0.1", "192.0.2.1"),
    );
    assert_eq!(t_null.len(), 1);
    assert_eq!(t_null[0].disposition, FlowDisposition::NullRouted);

    let t_loop = eng_bl.trace(
        &StartLocation::NodeVrf {
            node: "r1".into(),
            vrf: DEFAULT_VRF.into(),
        },
        icmp_flow("10.0.0.1", "198.51.100.1"),
    );
    assert_eq!(t_loop.len(), 1);
    assert_eq!(t_loop[0].disposition, FlowDisposition::Loop);

    let loops = DetectLoopsQuestion::new()
        .execute(&dp_bl)
        .expect("detect loops");
    assert!(
        !loops.rows().is_empty(),
        "DetectLoopsQuestion must detect r1 <-> r2 loop for 198.51.100.0/24"
    );

    // Part B: ECMP Diamond (src -> {mid1, mid2} -> dst)
    let mut src = make_device("src", Platform::CiscoIos);
    add_iface(&mut src, "Ethernet0", "10.1.0.1/30");
    add_iface(&mut src, "Ethernet1", "10.2.0.1/30");
    add_static(
        &mut src,
        "10.99.0.0/24",
        StaticRouteNextHop::Ip {
            address: ip4("10.1.0.2"),
        },
    );
    add_static(
        &mut src,
        "10.99.0.0/24",
        StaticRouteNextHop::Ip {
            address: ip4("10.2.0.2"),
        },
    );

    let mut mid1 = make_device("mid1", Platform::CiscoIos);
    add_iface(&mut mid1, "Ethernet0", "10.1.0.2/30");
    add_iface(&mut mid1, "Ethernet1", "10.3.0.1/30");
    add_static(
        &mut mid1,
        "10.99.0.0/24",
        StaticRouteNextHop::Ip {
            address: ip4("10.3.0.2"),
        },
    );

    let mut mid2 = make_device("mid2", Platform::CiscoIos);
    add_iface(&mut mid2, "Ethernet0", "10.2.0.2/30");
    add_iface(&mut mid2, "Ethernet1", "10.4.0.1/30");
    add_static(
        &mut mid2,
        "10.99.0.0/24",
        StaticRouteNextHop::Ip {
            address: ip4("10.4.0.2"),
        },
    );

    let mut dst = make_device("dst", Platform::CiscoIos);
    add_iface(&mut dst, "Ethernet0", "10.3.0.2/30");
    add_iface(&mut dst, "Ethernet1", "10.4.0.2/30");
    add_iface(&mut dst, "Loopback0", "10.99.0.1/24");

    let snap_ecmp = snapshot_from_devices([
        ("src".into(), Platform::CiscoIos, src),
        ("mid1".into(), Platform::CiscoIos, mid1),
        ("mid2".into(), Platform::CiscoIos, mid2),
        ("dst".into(), Platform::CiscoIos, dst),
    ]);
    let dp_ecmp = converge(&snap_ecmp);
    let traces = TracerouteEngine::new(&dp_ecmp).trace(
        &StartLocation::NodeVrf {
            node: "src".into(),
            vrf: DEFAULT_VRF.into(),
        },
        icmp_flow("10.1.0.1", "10.99.0.1"),
    );
    assert_eq!(
        traces.len(),
        2,
        "ECMP diamond must yield 2 traces: {traces:?}"
    );
    assert!(
        traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );
    let mid_nodes: BTreeSet<&str> = traces.iter().map(|t| t.hops[1].node.as_str()).collect();
    assert_eq!(mid_nodes, BTreeSet::from(["mid1", "mid2"]));
}

// ---------------------------------------------------------------------------
// 21. FlowTracerTest (NAT + ACL interaction)
// ---------------------------------------------------------------------------

#[test]
fn test_21_traceroute_dnat_and_acl_interaction() {
    // External client -> fw (outside: 203.0.113.1/24, inside: 10.0.0.1/24) -> server (10.0.0.10/24)
    // Static DNAT rewrites 203.0.113.10/32 -> 10.0.0.10/32 on ingress `outside`.
    // Egress ACL on `inside` permits dst 10.0.0.10/32 (post-DNAT) and denies others.
    let mut fw = make_device("fw", Platform::CiscoIos);
    add_iface(&mut fw, "outside", "203.0.113.1/24");
    add_iface(&mut fw, "inside", "10.0.0.1/24");
    fw.security_mut().ipv4_acls.insert(
        "ALLOW_SRV".into(),
        acl_permit_dst("ALLOW_SRV", "10.0.0.10/32"),
    );
    fw.interfaces
        .get_mut("inside")
        .expect("inside")
        .security_mut()
        .egress_ipv4_acl = Some("ALLOW_SRV".into());
    fw.security_mut().nat_rules.push(NatRule {
        name: "dnat-web".into(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IpPrefix::V4(pfx4("203.0.113.10/32"))),
        translated_prefix: Some(IpPrefix::V4(pfx4("10.0.0.10/32"))),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("outside".into()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });

    let snap = snapshot_from_devices([("fw".into(), Platform::CiscoIos, fw)])
        .with_host(
            HostEndpoint::new("server", "eth0")
                .with_ipv4(pfx4("10.0.0.10/24"))
                .with_gateway_ipv4(Ipv4Addr::new(10, 0, 0, 1)),
        )
        .with_host(
            HostEndpoint::new("blocked", "eth0")
                .with_ipv4(pfx4("10.0.0.20/24"))
                .with_gateway_ipv4(Ipv4Addr::new(10, 0, 0, 1)),
        );

    let dp = converge(&snap);
    let eng = TracerouteEngine::new(&dp);
    let start = StartLocation::Interface {
        node: "fw".into(),
        interface: "outside".into(),
    };

    // Traffic to VIP 203.0.113.10 is DNATed to 10.0.0.10, passes egress ACL, and is Accepted on server.
    let t_ok = eng.trace(&start, icmp_flow("198.51.100.5", "203.0.113.10"));
    assert_eq!(t_ok.len(), 1);
    assert_eq!(
        t_ok[0].disposition,
        FlowDisposition::Accepted,
        "DNATed flow to 203.0.113.10 -> 10.0.0.10 must be Accepted: {t_ok:?}"
    );
    assert_eq!(t_ok[0].hops.last().map(|h| h.node.as_str()), Some("server"));

    // Traffic directly to 10.0.0.20 is blocked by egress ACL on `inside` (DeniedOut).
    let t_denied = eng.trace(&start, icmp_flow("198.51.100.5", "10.0.0.20"));
    assert_eq!(t_denied.len(), 1);
    assert_eq!(t_denied[0].disposition, FlowDisposition::DeniedOut);
}

// ---------------------------------------------------------------------------
// 22. EvpnType5AristaTest (single-node multi-VRF EVPN Type-5 export & import)
// ---------------------------------------------------------------------------

#[test]
fn test_22_evpn_type5_arista_vrf_export_and_import() {
    // Single Arista node with vrf1 (originates 12.12.12.0/24, exports RT 15004:15004)
    // and vrf2 (imports RT 15004:15004) via L3 VNI 15004.
    let mut leaf = make_device("evpn-type5-arista", Platform::AristaEos);
    add_iface(&mut leaf, "Loopback0", "192.168.255.1/32");

    let mut vrf1 = NeutralVrf {
        name: "vrf1".into(),
        route_distinguisher: Some("192.168.255.1:15004".into()),
        ..NeutralVrf::default()
    };
    vrf1.export_route_targets.insert("15004:15004".into());
    leaf.vrfs.insert("vrf1".into(), vrf1);

    let mut vrf2 = NeutralVrf {
        name: "vrf2".into(),
        route_distinguisher: Some("192.168.255.1:15005".into()),
        ..NeutralVrf::default()
    };
    vrf2.import_route_targets.insert("15004:15004".into());
    leaf.vrfs.insert("vrf2".into(), vrf2);

    add_iface_in_vrf(&mut leaf, "Ethernet1", "vrf1", "12.12.12.2/24");

    let mut vni1 = VxlanVniConfig::l3(15004, "vrf1");
    vni1.source_interface = Some("Loopback0".into());
    vni1.route_distinguisher = Some("192.168.255.1:15004".into());
    vni1.export_rts.insert("15004:15004".into());
    leaf.overlays_mut().vxlan_vnis.insert(15004, vni1);

    let mut vni2 = VxlanVniConfig::l3(15005, "vrf2");
    vni2.source_interface = Some("Loopback0".into());
    vni2.route_distinguisher = Some("192.168.255.1:15005".into());
    vni2.import_rts.insert("15004:15004".into());
    leaf.overlays_mut().vxlan_vnis.insert(15005, vni2);

    let mut bgp_default = BgpProcess::new(65001);
    bgp_default.router_id = Some(Ipv4Addr::new(192, 168, 255, 1));
    leaf.routing.bgp_processes.push(bgp_default);

    let mut bgp_vrf1 = BgpProcess::new(65001);
    bgp_vrf1.vrf = "vrf1".into();
    bgp_vrf1.router_id = Some(Ipv4Addr::new(12, 12, 12, 2));
    bgp_vrf1.redistribute_connected = true;
    leaf.routing.bgp_processes.push(bgp_vrf1);

    let snap = snapshot_from_devices([("evpn-type5-arista".into(), Platform::AristaEos, leaf)]);
    let dp = converge(&snap);

    // Default VRF must NOT have 12.12.12.0/24 in its main RIB.
    assert!(!has_rib_prefix(
        &dp,
        "evpn-type5-arista",
        DEFAULT_VRF,
        "12.12.12.0/24"
    ));
    // vrf1 has Connected route for 12.12.12.0/24.
    assert!(has_rib_prefix_proto(
        &dp,
        "evpn-type5-arista",
        "vrf1",
        "12.12.12.0/24",
        RouteProtocol::Connected
    ));
    // EVPN RIB must contain a Type-5 route for 12.12.12.0/24.
    let evpn = dp
        .evpn_rib("evpn-type5-arista")
        .expect("evpn rib for evpn-type5-arista");
    assert!(
        evpn.type5_routes
            .iter()
            .any(|r| r.prefix == pfx("12.12.12.0/24")),
        "expected EVPN Type-5 route for 12.12.12.0/24, got: {:?}",
        evpn.type5_routes
    );
    // vrf2 imports the Type-5 route into its main RIB!
    assert!(
        has_rib_prefix(&dp, "evpn-type5-arista", "vrf2", "12.12.12.0/24"),
        "vrf2 must import 12.12.12.0/24 via RT 15004:15004"
    );
}

// ---------------------------------------------------------------------------
// 23. EvpnNxosTest (two-VTEP EVPN Type-5 L3VNI exchange & host reachability)
// ---------------------------------------------------------------------------

fn build_evpn_nxos_two_vtep_snapshot() -> NetworkSnapshot {
    // h1 (10.0.1.2/24) <-> r1 (tenant: 10.0.1.1/24, underlay: 10.0.3.1/24, lo0: 10.0.4.1/32)
    //                  <-> r2 (tenant: 10.0.2.1/24, underlay: 10.0.3.2/24, lo0: 10.0.4.2/32)
    //                  <-> h2 (10.0.2.2/24)
    let make_vtep = |name: &str,
                     tenant_cidr: &str,
                     underlay_cidr: &str,
                     lo_cidr: &str,
                     peer_underlay: &str,
                     peer_lo: &str,
                     rid: Ipv4Addr| {
        let mut r = make_device(name, Platform::CiscoNxos);
        let mut tenant = NeutralVrf {
            name: "tenant".into(),
            route_distinguisher: Some(format!("{rid}:10001")),
            ..NeutralVrf::default()
        };
        tenant.import_route_targets.insert("65001:10001".into());
        tenant.export_route_targets.insert("65001:10001".into());
        r.vrfs.insert("tenant".into(), tenant);

        add_iface(&mut r, "Ethernet1/1", underlay_cidr);
        add_iface(&mut r, "Loopback0", lo_cidr);
        add_iface_in_vrf(&mut r, "Ethernet1/2", "tenant", tenant_cidr);
        add_static(
            &mut r,
            &format!("{peer_lo}/32"),
            StaticRouteNextHop::Ip {
                address: ip4(peer_underlay),
            },
        );

        let mut vni = VxlanVniConfig::l3(10001, "tenant");
        vni.source_interface = Some("Loopback0".into());
        vni.route_distinguisher = Some(format!("{rid}:10001"));
        vni.import_rts.insert("65001:10001".into());
        vni.export_rts.insert("65001:10001".into());
        r.overlays_mut().vxlan_vnis.insert(10001, vni);

        let mut bgp_def = BgpProcess::new(65001);
        bgp_def.router_id = Some(rid);
        add_bgp_neighbor(&mut bgp_def, peer_underlay, 65001, |_| {});
        r.routing.bgp_processes.push(bgp_def);

        let mut bgp_t = BgpProcess::new(65001);
        bgp_t.vrf = "tenant".into();
        bgp_t.router_id = Some(rid);
        bgp_t.redistribute_connected = true;
        r.routing.bgp_processes.push(bgp_t);

        r
    };

    let r1 = make_vtep(
        "r1",
        "10.0.1.1/24",
        "10.0.3.1/24",
        "10.0.4.1/32",
        "10.0.3.2",
        "10.0.4.2",
        Ipv4Addr::new(10, 0, 4, 1),
    );
    let r2 = make_vtep(
        "r2",
        "10.0.2.1/24",
        "10.0.3.2/24",
        "10.0.4.2/32",
        "10.0.3.1",
        "10.0.4.1",
        Ipv4Addr::new(10, 0, 4, 2),
    );

    snapshot_from_devices([
        ("r1".into(), Platform::CiscoNxos, r1),
        ("r2".into(), Platform::CiscoNxos, r2),
    ])
    .with_host(
        HostEndpoint::new("h1", "i1")
            .with_ipv4(pfx4("10.0.1.2/24"))
            .with_gateway_ipv4(Ipv4Addr::new(10, 0, 1, 1))
            .with_vrf("tenant"),
    )
    .with_host(
        HostEndpoint::new("h2", "i1")
            .with_ipv4(pfx4("10.0.2.2/24"))
            .with_gateway_ipv4(Ipv4Addr::new(10, 0, 2, 1))
            .with_vrf("tenant"),
    )
}

#[test]
fn test_23_evpn_type5_nxos_two_vtep_control_plane() {
    let snap = build_evpn_nxos_two_vtep_snapshot();
    let dp = converge(&snap);

    let l3_vnis = EvpnL3VniPropertiesQuestion::new().execute(&snap);
    assert_eq!(
        l3_vnis.rows().len(),
        2,
        "expected L3 VNI 10001 on r1 and r2"
    );

    let evpn_tbl = EvpnRibQuestion::new().execute(&dp);
    assert_eq!(
        evpn_tbl.rows().len(),
        4,
        "expected local + remote EVPN Type-5 routes on r1 and r2, got: {:?}",
        evpn_tbl.rows()
    );
    assert!(
        has_rib_prefix_proto(&dp, "r1", "tenant", "10.0.2.0/24", RouteProtocol::EvpnType5),
        "r1 tenant VRF must learn 10.0.2.0/24 via EVPN Type-5"
    );
    assert!(
        has_rib_prefix_proto(&dp, "r2", "tenant", "10.0.1.0/24", RouteProtocol::EvpnType5),
        "r2 tenant VRF must learn 10.0.1.0/24 via EVPN Type-5"
    );

    if let Some(corpus) = find_corpus_dir() {
        let (_csnap, cdp) = load_corpus_rig(
            &corpus,
            "projects/batfish/src/test/resources/org/batfish/dataplane/testrigs/evpn-l3-vnis",
        );
        let routes = RoutesQuestion::new().execute(&cdp);
        assert_ne!(routes.rows().len(), 0);
        assert!(has_rib_prefix_proto(
            &cdp,
            "r1",
            "tenant",
            "10.0.2.0/24",
            RouteProtocol::EvpnType5
        ));
        assert!(has_rib_prefix_proto(
            &cdp,
            "r2",
            "tenant",
            "10.0.1.0/24",
            RouteProtocol::EvpnType5
        ));
    }
}

#[test]
fn test_25_gap_evpn_nxos_vtep_data_plane_forwarding() {
    let snap = build_evpn_nxos_two_vtep_snapshot();
    let dp = converge(&snap);
    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::NodeVrf {
            node: "h1".into(),
            vrf: "tenant".into(),
        },
        icmp_flow("10.0.1.2", "10.0.2.2"),
    );
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "h1 -> h2 must succeed across EVPN L3VNI 10001 tunnel, got: {traces:?}"
    );
}

// ---------------------------------------------------------------------------
// 24. BgpAdvertiseExternalTest & BgpExportTrackTest (known parity gaps)
// ---------------------------------------------------------------------------

#[test]
fn test_24_bgp_advertise_external_demoted_best_ebgp_path() {
    // Mirrors BgpAdvertiseExternalTest#testADemotedBestEbgpPathStaysAdvertised:
    // r2 (AS 65000) learns 192.0.2.0/24 via eBGP from r1 (AS 65001, LP 100),
    // and prefers an iBGP route from r3 (LP 200, learned from r6 AS 65006).
    // r2 has `advertise-external` toward iBGP peer r4 (not an RR), so r4 must
    // still receive r1's eBGP path [65001].
    let prefix = pfx("192.0.2.0/24");

    let mut r1 = make_device("r1", Platform::CiscoIos);
    add_iface(&mut r1, "Ethernet0", "10.0.12.0/31");
    add_static(&mut r1, "192.0.2.0/24", StaticRouteNextHop::Discard);
    let mut b1 = BgpProcess::new(65001);
    b1.router_id = Some(Ipv4Addr::new(10, 0, 12, 0));
    b1.redistribute_static = true;
    add_bgp_neighbor(&mut b1, "10.0.12.1", 65000, |_| {});
    r1.routing.bgp_processes.push(b1);

    let mut r6 = make_device("r6", Platform::CiscoIos);
    add_iface(&mut r6, "Ethernet0", "10.0.36.0/31");
    add_static(&mut r6, "192.0.2.0/24", StaticRouteNextHop::Discard);
    let mut b6 = BgpProcess::new(65006);
    b6.router_id = Some(Ipv4Addr::new(10, 0, 36, 0));
    b6.redistribute_static = true;
    add_bgp_neighbor(&mut b6, "10.0.36.1", 65000, |_| {});
    r6.routing.bgp_processes.push(b6);

    let mut r3 = make_device("r3", Platform::CiscoIos);
    add_iface(&mut r3, "Ethernet0", "10.0.36.1/31");
    add_iface(&mut r3, "Ethernet1", "10.0.23.1/31");
    let mut lp200 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    lp200.set_local_preference = Some(200);
    r3.policy_mut().route_policies.insert(
        "LP200".into(),
        RoutePolicy {
            name: "LP200".into(),
            statements: vec![lp200],
        },
    );
    let mut b3 = BgpProcess::new(65000);
    b3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    add_bgp_neighbor(&mut b3, "10.0.36.0", 65006, |n| {
        n.import_policy = Some("LP200".into());
    });
    add_bgp_neighbor(&mut b3, "10.0.23.0", 65000, |n| {
        n.next_hop_self = true;
    });
    r3.routing.bgp_processes.push(b3);

    let mut r2 = make_device("r2", Platform::CiscoIos);
    add_iface(&mut r2, "Ethernet0", "10.0.12.1/31");
    add_iface(&mut r2, "Ethernet1", "10.0.23.0/31");
    add_iface(&mut r2, "Ethernet2", "10.0.24.0/31");
    let mut b2 = BgpProcess::new(65000);
    b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    add_bgp_neighbor(&mut b2, "10.0.12.0", 65001, |_| {});
    add_bgp_neighbor(&mut b2, "10.0.23.1", 65000, |_| {});
    add_bgp_neighbor(&mut b2, "10.0.24.1", 65000, |n| {
        n.next_hop_self = true;
        n.advertise_external = true;
    });
    r2.routing.bgp_processes.push(b2);

    let mut r4 = make_device("r4", Platform::CiscoIos);
    add_iface(&mut r4, "Ethernet0", "10.0.24.1/31");
    let mut b4 = BgpProcess::new(65000);
    b4.router_id = Some(Ipv4Addr::new(4, 4, 4, 4));
    add_bgp_neighbor(&mut b4, "10.0.24.0", 65000, |_| {});
    r4.routing.bgp_processes.push(b4);

    let snap = snapshot_from_devices([
        ("r1".into(), Platform::CiscoIos, r1),
        ("r2".into(), Platform::CiscoIos, r2),
        ("r3".into(), Platform::CiscoIos, r3),
        ("r4".into(), Platform::CiscoIos, r4),
        ("r6".into(), Platform::CiscoIos, r6),
    ]);
    let dp = converge(&snap);

    let r4_route = &dp.bgp_routes("r4", DEFAULT_VRF).expect("r4 bgp")[&prefix];
    assert_eq!(r4_route.as_path, vec![65001]);
}

#[test]
fn test_26_gap_corpus_bgp_withdrawals_codec_lowering() {
    let Some(corpus) = find_corpus_dir() else {
        return;
    };
    let target = pfx("5.5.5.5/32");
    let (_s1, dp1) = load_corpus_rig(
        &corpus,
        "projects/allinone/src/test/resources/org/batfish/e2e/bgp/withdrawals",
    );
    let l1 = dp1
        .bgp_routes("l", DEFAULT_VRF)
        .or_else(|| dp1.bgp_routes("L", DEFAULT_VRF))
        .expect("corpus withdrawals L bgp");
    assert_eq!(l1[&target].as_path, vec![2, 4, 5, 3]);

    let (_s2, dp2) = load_corpus_rig(
        &corpus,
        "projects/allinone/src/test/resources/org/batfish/e2e/bgp/withdrawals_add_path",
    );
    // Note: S converges to [4, 5, 3] from B->M2->M1 (preferring LP 100 over A's LP 50);
    // L resolves iBGP next-hop 2.1.1.2 via `0.0.0.0/0 discard` which requires
    // `CompactNextHop::Discard` BGP next-hop resolvability in `control_plane.rs`.
    let s2_bgp = dp2
        .bgp_routes("s", DEFAULT_VRF)
        .or_else(|| dp2.bgp_routes("S", DEFAULT_VRF))
        .expect("corpus withdrawals_add_path S bgp");
    assert_eq!(s2_bgp[&target].as_path, vec![4, 5, 3]);
}
