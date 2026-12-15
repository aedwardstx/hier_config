//! End-to-end integration tests for all 14 upstream Batfish `dataplane/testrigs/*`
//! fixtures.
//!
//! Skips gracefully when `BATFISH_CORPUS_DIR` (or `.cache/batfish-corpus`) is
//! absent on disk; executes full protocol and forwarding assertions when the
//! corpus is present.
//!
//! Active tests verify every currently-implemented protocol and forwarding
//! invariant with strict assertions. Genuine upstream codec/engine gaps
//! discovered during porting are captured in dedicated `#[ignore = "KNOWN GAP: ..."]`
//! tests with exact unweakened assertions so they serve as a live parity backlog.

#![forbid(unsafe_code)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use hier_config_batfish_compat::{BatfishSnapshotLoader, LoadedSnapshot};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, RouteProtocol, StartLocation, TcpFlags, TracerouteEngine,
    TrackEvaluator,
};
use hier_config_ir::{DEFAULT_VRF, IpPrefix};
use hier_config_questions::{
    BgpRibQuestion, BgpSessionCompatibilityQuestion, BgpSessionStatusQuestion, DetectLoopsQuestion,
    EvpnL3VniPropertiesQuestion, EvpnRibQuestion, VxlanVniPropertiesQuestion,
};

const TESTRIGS_REL_PREFIX: &str =
    "projects/batfish/src/test/resources/org/batfish/dataplane/testrigs";

fn is_readable_corpus(root: &Path) -> bool {
    fs::read_dir(root.join(TESTRIGS_REL_PREFIX)).is_ok()
}

fn find_upstream_batfish_corpus() -> Option<PathBuf> {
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

fn load_and_converge(corpus: &Path, rig: &str) -> (LoadedSnapshot, Dataplane) {
    let dir = corpus.join(TESTRIGS_REL_PREFIX).join(rig);
    assert!(
        dir.is_dir(),
        "expected upstream testrig directory at {}",
        dir.display()
    );
    let loader = BatfishSnapshotLoader::new();
    let snap = loader
        .load(&dir)
        .unwrap_or_else(|err| panic!("failed to load testrig '{rig}': {err}"));
    assert!(
        !snap.snapshot.devices().is_empty(),
        "testrig '{rig}' loaded 0 devices"
    );
    let dp = Dataplane::from_snapshot(&snap.snapshot);
    assert!(
        dp.report().converged,
        "testrig '{rig}' did not converge: {:?}",
        dp.report()
    );
    (snap, dp)
}

fn has_rib_route(dp: &Dataplane, node: &str, vrf: &str, prefix_str: &str) -> bool {
    let prefix: IpPrefix = prefix_str.parse().expect("valid prefix");
    dp.vrf_rib(node, vrf)
        .and_then(|rib| rib.routes_for_prefix(prefix))
        .is_some_and(|routes| !routes.is_empty())
}

fn has_rib_route_with_protocol(
    dp: &Dataplane,
    node: &str,
    vrf: &str,
    prefix_str: &str,
    proto: RouteProtocol,
) -> bool {
    let prefix: IpPrefix = prefix_str.parse().expect("valid prefix");
    dp.vrf_rib(node, vrf)
        .and_then(|rib| rib.routes_for_prefix(prefix))
        .is_some_and(|routes| routes.iter().any(|r| r.protocol == proto))
}

fn icmp_flow(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

// ---------------------------------------------------------------------------
// 1. bgp-resolution
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_01_bgp_resolution() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping bgp-resolution: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "bgp-resolution");
    assert_eq!(loaded.snapshot.devices().len(), 2);

    // r2 originates 5.5.5.5/32 static -> Null0 and redistributes it into eBGP.
    assert!(
        has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, "5.5.5.5/32", RouteProtocol::Static),
        "r2 must have static route 5.5.5.5/32 -> null0"
    );
    assert!(
        has_rib_route_with_protocol(&dp, "r1", DEFAULT_VRF, "5.5.5.5/32", RouteProtocol::Ebgp),
        "r1 must learn 5.5.5.5/32 via eBGP from r2"
    );
    // r1 receives external BGP announcement for 4.0.0.0/8 with next-hop 5.5.5.5,
    // recursively resolves it via r2's 5.5.5.5/32, and re-advertises 4.0.0.0/8 to r2.
    assert!(
        has_rib_route_with_protocol(&dp, "r1", DEFAULT_VRF, "4.0.0.0/8", RouteProtocol::Ibgp),
        "r1 must recursively resolve external BGP route 4.0.0.0/8 via next-hop 5.5.5.5"
    );
    assert!(
        has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, "4.0.0.0/8", RouteProtocol::Ebgp),
        "r2 must learn 4.0.0.0/8 via eBGP from r1"
    );

    // Traceroute from r1 toward 5.5.5.5 traverses r2 and hits Null0 discard.
    let trace_nhip = TracerouteEngine::new(&dp).trace(
        &StartLocation::NodeVrf {
            node: "r1".to_string(),
            vrf: DEFAULT_VRF.to_string(),
        },
        icmp_flow(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(5, 5, 5, 5)),
    );
    assert!(
        trace_nhip
            .iter()
            .any(|t| t.disposition == FlowDisposition::NullRouted),
        "r1 -> 5.5.5.5 must forward to r2 and hit Null0, got: {trace_nhip:?}"
    );

    // Traceroute from r1 toward 4.0.0.1 resolves recursively through 5.5.5.5 -> r2,
    // and r2 points 4.0.0.0/8 back to r1 (genuine r1 <-> r2 forwarding loop).
    let trace_ext = TracerouteEngine::new(&dp).trace(
        &StartLocation::NodeVrf {
            node: "r1".to_string(),
            vrf: DEFAULT_VRF.to_string(),
        },
        icmp_flow(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(4, 0, 0, 1)),
    );
    assert!(
        trace_ext
            .iter()
            .any(|t| t.disposition == FlowDisposition::Loop),
        "r1 -> 4.0.0.1 must recursively forward to r2 and loop back via r2's eBGP route, got: {trace_ext:?}"
    );
}

// ---------------------------------------------------------------------------
// 2. bgp-resolution-loop
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_02_bgp_resolution_loop() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping bgp-resolution-loop: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "bgp-resolution-loop");
    assert_eq!(loaded.snapshot.devices().len(), 3);

    let loops = DetectLoopsQuestion::new()
        .execute(&dp)
        .expect("detect loops");
    assert!(
        loops.is_empty(),
        "bgp-resolution-loop must not install forwarding loops, got: {loops:?}"
    );

    let bgp = BgpRibQuestion::new().execute(&dp);
    assert!(
        bgp.len() >= 2,
        "r2 must receive both eBGP (r3) and iBGP (r1) 0.0.0.0/0 candidates"
    );
    assert!(
        has_rib_route(&dp, "r2", DEFAULT_VRF, "0.0.0.0/0"),
        "r2 must have a converged default route"
    );
}

#[test]
#[ignore = "KNOWN GAP: NX-OS route-map `set ip next-hop 5.5.5.5` is not applied in BGP policy evaluation, leaving iBGP next-hop as 12.12.12.2 instead of triggering recursive-loop rejection and eBGP fallback"]
fn test_gap_02_bgp_resolution_loop_nxos_set_ip_next_hop() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (_loaded, dp) = load_and_converge(&corpus, "bgp-resolution-loop");
    assert!(
        has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, "0.0.0.0/0", RouteProtocol::Ebgp),
        "r2 must reject self-recursive iBGP 0.0.0.0/0 (next-hop 5.5.5.5) and install eBGP 0.0.0.0/0 from r3"
    );
}

// ---------------------------------------------------------------------------
// 3-5. bgp-dynamic-session{, -misconfigured, -no-update-source}
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_03_bgp_dynamic_session() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping bgp-dynamic-session: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "bgp-dynamic-session");
    assert_eq!(loaded.snapshot.devices().len(), 4);

    let compat = BgpSessionCompatibilityQuestion::new().execute(&dp);
    assert_eq!(compat.len(), 4, "expected 4 BGP session compatibility rows");

    // Static eBGP session between r1 and r2 must be ESTABLISHED.
    let status = BgpSessionStatusQuestion::new().execute(&dp);
    let r1_r2_established = status.rows().iter().any(|row| {
        row.get("node").and_then(|v| v.as_str()) == Some("r1")
            && row.get("remote_node").and_then(|v| v.as_str()) == Some("r2")
            && row.get("established_status").and_then(|v| v.as_str()) == Some("ESTABLISHED")
    });
    assert!(
        r1_r2_established,
        "static eBGP session r1 <-> r2 must be ESTABLISHED"
    );

    // r3 and r4 originate their Loopback1 prefixes into local BGP RIB.
    let r3_bgp = dp.bgp_routes("r3", DEFAULT_VRF).expect("r3 bgp rib");
    let r4_bgp = dp.bgp_routes("r4", DEFAULT_VRF).expect("r4 bgp rib");
    assert!(r3_bgp.contains_key(&"9.9.9.33/32".parse().expect("valid prefix")));
    assert!(r4_bgp.contains_key(&"9.9.9.44/32".parse().expect("valid prefix")));
}

#[test]
#[ignore = "KNOWN GAP: Cisco IOS `bgp listen range <prefix> peer-group <pg>` dynamic BGP passive peering is not yet lowered/matched"]
fn test_gap_03_bgp_dynamic_session_listen_range() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (_loaded, dp) = load_and_converge(&corpus, "bgp-dynamic-session");
    assert!(
        has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, "9.9.9.33/32", RouteProtocol::Ebgp),
        "r2 must learn 9.9.9.33/32 from dynamic peer r3"
    );
    assert!(
        has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, "9.9.9.44/32", RouteProtocol::Ebgp),
        "r2 must learn 9.9.9.44/32 from dynamic peer r4"
    );
    assert!(
        has_rib_route_with_protocol(&dp, "r1", DEFAULT_VRF, "9.9.9.33/32", RouteProtocol::Ebgp),
        "r1 must learn 9.9.9.33/32 via r2"
    );
    assert!(
        has_rib_route_with_protocol(&dp, "r1", DEFAULT_VRF, "9.9.9.44/32", RouteProtocol::Ebgp),
        "r1 must learn 9.9.9.44/32 via r2"
    );
}

#[test]
fn test_dataplane_rig_04_bgp_dynamic_session_misconfigured() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping bgp-dynamic-session-misconfigured: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "bgp-dynamic-session-misconfigured");
    assert_eq!(loaded.snapshot.devices().len(), 4);

    // r4's Loopback0 is misconfigured as 9.9.99.4/32 (outside 9.9.9.0/24),
    // so r2 must never learn 9.9.9.44/32.
    assert!(
        has_rib_route_with_protocol(
            &dp,
            "r4",
            DEFAULT_VRF,
            "9.9.99.4/32",
            RouteProtocol::Connected
        ),
        "r4 must have misconfigured Loopback0 9.9.99.4/32"
    );
    assert!(
        !has_rib_route(&dp, "r2", DEFAULT_VRF, "9.9.9.44/32"),
        "r2 must NOT learn 9.9.9.44/32 from misconfigured peer r4"
    );
}

#[test]
#[ignore = "KNOWN GAP: Cisco IOS `bgp listen range` dynamic BGP passive peering is not yet lowered/matched"]
fn test_gap_04_bgp_dynamic_session_misconfigured_valid_peer_r3() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (_loaded, dp) = load_and_converge(&corpus, "bgp-dynamic-session-misconfigured");
    assert!(
        has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, "9.9.9.33/32", RouteProtocol::Ebgp),
        "r2 must learn 9.9.9.33/32 from valid dynamic peer r3 while rejecting r4"
    );
    assert!(
        !has_rib_route(&dp, "r2", DEFAULT_VRF, "9.9.9.44/32"),
        "r2 must NOT learn 9.9.9.44/32 from misconfigured peer r4"
    );
}

#[test]
fn test_dataplane_rig_05_bgp_dynamic_session_no_update_source() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping bgp-dynamic-session-no-update-source: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "bgp-dynamic-session-no-update-source");
    assert_eq!(loaded.snapshot.devices().len(), 4);

    // Direct L3 subnets between r2-r3 (2.0.0.0/30) and r2-r4 (2.0.0.8/30) are connected.
    assert!(has_rib_route_with_protocol(
        &dp,
        "r2",
        DEFAULT_VRF,
        "2.0.0.0/30",
        RouteProtocol::Connected
    ));
    assert!(has_rib_route_with_protocol(
        &dp,
        "r2",
        DEFAULT_VRF,
        "2.0.0.8/30",
        RouteProtocol::Connected
    ));
    // Static eBGP r1 <-> r2 establishes.
    let status = BgpSessionStatusQuestion::new().execute(&dp);
    assert!(status.rows().iter().any(|row| {
        row.get("node").and_then(|v| v.as_str()) == Some("r1")
            && row.get("established_status").and_then(|v| v.as_str()) == Some("ESTABLISHED")
    }));
}

#[test]
#[ignore = "KNOWN GAP: Cisco IOS `bgp listen range <prefix> peer-group <pg> remote-as <as>` without update-source is not yet lowered/matched"]
fn test_gap_05_bgp_dynamic_session_no_update_source_listen_range() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (_loaded, dp) = load_and_converge(&corpus, "bgp-dynamic-session-no-update-source");
    assert!(
        has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, "3.3.3.3/32", RouteProtocol::Ebgp),
        "r2 must learn 3.3.3.3/32 from r3 via dynamic listen range without update-source"
    );
    assert!(
        has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, "4.4.4.4/32", RouteProtocol::Ebgp),
        "r2 must learn 4.4.4.4/32 from r4 via dynamic listen range without update-source"
    );
}

// ---------------------------------------------------------------------------
// 6-10. EVPN testrigs (L2 VNIs, L3 VNIs, L3 VNIs one-sided, Type-5 routes)
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_06_evpn_l2_vnis() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping evpn-l2-vnis: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "evpn-l2-vnis");
    assert_eq!(loaded.snapshot.devices().len(), 3);
    assert!(loaded.snapshot.devices().contains_key("leaf1"));
    assert!(loaded.snapshot.devices().contains_key("leaf2"));
    assert!(loaded.snapshot.devices().contains_key("spine"));
    assert!(dp.topology().layer1.is_some());
}

#[test]
#[ignore = "KNOWN GAP: Cumulus NCLU `net add vxlan ... vxlan id` and `net add bgp l2vpn evpn` are not yet lowered into VXLAN VNIs / EVPN"]
fn test_gap_06_evpn_l2_vnis_cumulus_nclu_lowering() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (_loaded, dp) = load_and_converge(&corpus, "evpn-l2-vnis");
    let vnis = VxlanVniPropertiesQuestion::new().execute(&dp);
    assert!(
        !vnis.is_empty(),
        "evpn-l2-vnis must discover L2 VNI 10010 on leaf1 and leaf2"
    );
}

#[test]
fn test_dataplane_rig_07_evpn_l3_vnis() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping evpn-l3-vnis: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "evpn-l3-vnis");
    assert_eq!(loaded.snapshot.devices().len(), 2);
    assert_eq!(loaded.snapshot.hosts().len(), 2);

    let l3_vnis = EvpnL3VniPropertiesQuestion::new().execute(&loaded.snapshot);
    assert_eq!(
        l3_vnis.len(),
        2,
        "evpn-l3-vnis must discover L3 VNI 10001 on both r1 and r2"
    );

    let evpn = EvpnRibQuestion::new().execute(&dp);
    assert_eq!(
        evpn.len(),
        4,
        "evpn-l3-vnis must advertise local and remote Type-5 routes on both r1 and r2"
    );

    assert!(
        has_rib_route_with_protocol(&dp, "r1", "tenant", "10.0.2.0/24", RouteProtocol::EvpnType5),
        "r1 tenant VRF must learn 10.0.2.0/24 via EVPN Type-5"
    );
    assert!(
        has_rib_route_with_protocol(&dp, "r2", "tenant", "10.0.1.0/24", RouteProtocol::EvpnType5),
        "r2 tenant VRF must learn 10.0.1.0/24 via EVPN Type-5"
    );
}

#[test]
fn test_dataplane_rig_08_evpn_l3_vnis_one_sided() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping evpn-l3-vnis-one-sided: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "evpn-l3-vnis-one-sided");
    assert_eq!(loaded.snapshot.devices().len(), 2);

    let l3_vnis = EvpnL3VniPropertiesQuestion::new().execute(&loaded.snapshot);
    assert_eq!(l3_vnis.len(), 2);

    // r2 exports 10.0.2.0/24 and r1 has `route-target import auto evpn`, so r1 learns 10.0.2.0/24.
    assert!(
        has_rib_route_with_protocol(&dp, "r1", "tenant", "10.0.2.0/24", RouteProtocol::EvpnType5),
        "r1 tenant VRF must import 10.0.2.0/24 from r2"
    );
}

#[test]
#[ignore = "KNOWN GAP: EVPN Type-5 export ignores import-only `route-target import auto` and missing `redistribute direct` on r1, leaking 10.0.1.0/24 to r2"]
fn test_gap_08_evpn_l3_vnis_one_sided_asymmetry() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (_loaded, dp) = load_and_converge(&corpus, "evpn-l3-vnis-one-sided");
    assert!(
        !has_rib_route(&dp, "r2", "tenant", "10.0.1.0/24"),
        "r2 tenant VRF must NOT learn 10.0.1.0/24 (r1 has import-only RT and no redistribute direct)"
    );
}

#[test]
fn test_dataplane_rig_09_evpn_type5_routes() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping evpn-type5-routes: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "evpn-type5-routes");
    assert_eq!(loaded.snapshot.devices().len(), 8);
    assert!(dp.topology().layer1.is_some());
}

#[test]
#[ignore = "KNOWN GAP: Cumulus NCLU `net add vrf <vrf> vni <id>` and `l2vpn evpn advertise ipv4 unicast` are not yet lowered into L3 VNIs / EVPN"]
fn test_gap_09_evpn_type5_routes_cumulus_nclu_lowering() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "evpn-type5-routes");
    let l3_vnis = EvpnL3VniPropertiesQuestion::new().execute(&loaded.snapshot);
    let evpn = EvpnRibQuestion::new().execute(&dp);
    assert!(
        !l3_vnis.is_empty(),
        "evpn-type5-routes must discover L3 VNI 1004001 across Cumulus leaves/exitgateway"
    );
    assert!(
        !evpn.is_empty(),
        "evpn-type5-routes must advertise EVPN Type-5 routes"
    );
}

#[test]
fn test_dataplane_rig_10_bgp_evpn_type5_route_test() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping bgp-evpn-type5-route-test: corpus not found");
        return;
    };
    let (loaded, _dp) = load_and_converge(&corpus, "bgp-evpn-type5-route-test");
    assert_eq!(loaded.snapshot.devices().len(), 4);
    assert!(loaded.snapshot.devices().contains_key("edge1"));
    assert!(loaded.snapshot.devices().contains_key("router1"));
}

#[test]
#[ignore = "KNOWN GAP: Junos `routing-instances ... protocols evpn ip-prefix-routes vni` is not yet lowered into L3 VNIs / EVPN"]
fn test_gap_10_bgp_evpn_type5_route_test_junos_lowering() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "bgp-evpn-type5-route-test");
    let l3_vnis = EvpnL3VniPropertiesQuestion::new().execute(&loaded.snapshot);
    let evpn = EvpnRibQuestion::new().execute(&dp);
    assert!(
        !l3_vnis.is_empty(),
        "bgp-evpn-type5-route-test must discover Junos L3 VNIs 50000/50001"
    );
    assert!(
        !evpn.is_empty(),
        "bgp-evpn-type5-route-test must advertise EVPN Type-5 routes"
    );
}

// ---------------------------------------------------------------------------
// 11. track
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_11_track() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping track: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "track");
    let r1 = loaded.snapshot.devices().get("r1").expect("r1 present");
    let r1_ribs = dp.device_ribs("r1").expect("r1 ribs");

    // NX-OS codec lowers tracks 20, 30, 50, 60 (route reachability & interface line-protocol).
    for id in [20_u32, 30, 50, 60] {
        assert!(
            r1.model.track_objects.contains_key(&id),
            "r1 must parse NX-OS track {id}"
        );
    }

    // Evaluate parsed TrackObjects against the converged RIBs via TrackEvaluator:
    // - track 20: ip route 10.2.0.0/24 reachability -> UP (Ethernet1/2 is no shutdown)
    // - track 30: interface Ethernet1/2 line-protocol -> UP
    // - track 50: ip route 10.3.0.0/24 reachability -> DOWN (Ethernet1/3 is shutdown)
    // - track 60: interface Ethernet1/3 line-protocol -> DOWN
    let eval = TrackEvaluator::new();
    assert!(eval.evaluate_object(&r1.model.track_objects[&20], &r1.model, r1_ribs));
    assert!(eval.evaluate_object(&r1.model.track_objects[&30], &r1.model, r1_ribs));
    assert!(!eval.evaluate_object(&r1.model.track_objects[&50], &r1.model, r1_ribs));
    assert!(!eval.evaluate_object(&r1.model.track_objects[&60], &r1.model, r1_ribs));

    // Verify TrackEvaluator override flips state cleanly.
    let override_eval = TrackEvaluator::new()
        .with_override(20, false)
        .with_override(50, true);
    assert!(!override_eval.evaluate_object(&r1.model.track_objects[&20], &r1.model, r1_ribs));
    assert!(override_eval.evaluate_object(&r1.model.track_objects[&50], &r1.model, r1_ribs));
}

#[test]
#[ignore = "KNOWN GAP: NX-OS codec does not lower `ip route <prefix> <nh> track <id>` static routes or `track ... reachability hmm`"]
fn test_gap_11_track_nxos_tracked_static_routes() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (_loaded, dp) = load_and_converge(&corpus, "track");
    assert!(
        has_rib_route(&dp, "r1", DEFAULT_VRF, "10.0.2.0/24"),
        "track 20 (10.2.0.0/24 reachable) UP must install 10.0.2.0/24"
    );
    assert!(
        has_rib_route(&dp, "r1", DEFAULT_VRF, "10.0.3.0/24"),
        "track 30 (Ethernet1/2 up) UP must install 10.0.3.0/24"
    );
    assert!(
        !has_rib_route(&dp, "r1", DEFAULT_VRF, "10.0.5.0/24"),
        "track 50 (10.3.0.0/24 unreachable) DOWN must NOT install 10.0.5.0/24"
    );
    assert!(
        !has_rib_route(&dp, "r1", DEFAULT_VRF, "10.0.6.0/24"),
        "track 60 (Ethernet1/3 shutdown) DOWN must NOT install 10.0.6.0/24"
    );
}

// ---------------------------------------------------------------------------
// 12. hmm
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_12_hmm() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping hmm: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "hmm");
    assert_eq!(loaded.snapshot.devices().len(), 2);
    assert!(dp.topology().layer1.is_some());

    assert!(
        has_rib_route_with_protocol(
            &dp,
            "r1",
            DEFAULT_VRF,
            "192.0.2.0/24",
            RouteProtocol::Connected
        ),
        "r1 must have connected route 192.0.2.0/24 on Vlan2"
    );
    assert!(
        has_rib_route_with_protocol(
            &dp,
            "r2",
            DEFAULT_VRF,
            "192.0.2.0/24",
            RouteProtocol::Connected
        ),
        "r2 must have connected route 192.0.2.0/24 on GigabitEthernet0/0"
    );
}

// ---------------------------------------------------------------------------
// 13. rip
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_13_rip() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping rip: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "rip");
    assert_eq!(loaded.snapshot.devices().len(), 3);

    // RIP fixed-point convergence across r1 <-> r2 with hop-count metric 1.
    assert!(
        has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, "1.0.0.0/8", RouteProtocol::Rip),
        "r2 must learn 1.0.0.0/8 via RIP from r1"
    );
    assert!(
        has_rib_route_with_protocol(&dp, "r1", DEFAULT_VRF, "3.0.0.0/8", RouteProtocol::Rip),
        "r1 must learn 3.0.0.0/8 via RIP from r2"
    );

    let r2_rip = dp
        .vrf_rib("r2", DEFAULT_VRF)
        .and_then(|rib| rib.routes_for_prefix("1.0.0.0/8".parse().expect("valid prefix")))
        .expect("r2 RIP route for 1.0.0.0/8");
    assert!(
        r2_rip
            .iter()
            .any(|r| r.protocol == RouteProtocol::Rip && r.metric == 1),
        "expected RIP hop-count metric 1 for 1.0.0.0/8 on r2, got: {r2_rip:?}"
    );

    // Concrete traceroute r1 -> 3.0.0.1 traverses r2 via RIP and is Accepted.
    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::NodeVrf {
            node: "r1".to_string(),
            vrf: DEFAULT_VRF.to_string(),
        },
        icmp_flow(Ipv4Addr::new(1, 0, 0, 1), Ipv4Addr::new(3, 0, 0, 1)),
    );
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "traceroute r1 -> 3.0.0.1 via RIP must be Accepted, got: {traces:?}"
    );
}

#[test]
#[ignore = "KNOWN GAP: BGP `redistribute rip` on r2 does not yet inject RIP routes into BGP Loc-RIB for advertisement to r3"]
fn test_gap_13_rip_bgp_redistribution() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (_loaded, dp) = load_and_converge(&corpus, "rip");
    assert!(
        has_rib_route_with_protocol(&dp, "r3", DEFAULT_VRF, "1.0.0.0/8", RouteProtocol::Ebgp),
        "r3 must learn 1.0.0.0/8 via eBGP redistributed from RIP on r2"
    );
    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::NodeVrf {
            node: "r3".to_string(),
            vrf: DEFAULT_VRF.to_string(),
        },
        icmp_flow(Ipv4Addr::new(3, 0, 0, 2), Ipv4Addr::new(1, 0, 0, 1)),
    );
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "traceroute r3 -> 1.0.0.1 must be Accepted, got: {traces:?}"
    );
}

// ---------------------------------------------------------------------------
// 14. a10-kernel-routes
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_14_a10_kernel_routes() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping a10-kernel-routes: corpus not found");
        return;
    };
    let (loaded, dp) = load_and_converge(&corpus, "a10-kernel-routes");
    assert_eq!(loaded.snapshot.devices().len(), 2);
    assert!(loaded.snapshot.devices().contains_key("r1"));
    assert!(loaded.snapshot.devices().contains_key("r2"));
    assert!(dp.topology().layer1.is_some());
}

#[test]
#[ignore = "KNOWN GAP: A10 ACOS codec does not yet lower `ip address <ip> /<prefixlen>` (space before slash) or `vrrp-a` floating-ip kernel routes"]
fn test_gap_14_a10_kernel_routes_lowering() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        return;
    };
    let (_loaded, dp) = load_and_converge(&corpus, "a10-kernel-routes");
    assert!(
        has_rib_route_with_protocol(
            &dp,
            "r1",
            DEFAULT_VRF,
            "10.0.1.0/24",
            RouteProtocol::Connected
        ),
        "r1 must have connected route 10.0.1.0/24"
    );
    assert!(
        has_rib_route_with_protocol(
            &dp,
            "r2",
            DEFAULT_VRF,
            "10.0.2.0/24",
            RouteProtocol::Connected
        ),
        "r2 must have connected route 10.0.2.0/24"
    );
}
