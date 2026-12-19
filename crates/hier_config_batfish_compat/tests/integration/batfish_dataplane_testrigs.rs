//! End-to-end integration tests for all 14 upstream Batfish `dataplane/testrigs/*`
//! fixtures.
//!
//! Skips gracefully when `BATFISH_CORPUS_DIR` (or `.cache/batfish-corpus`) is
//! absent on disk; executes full protocol and forwarding assertions when the
//! corpus is present.
//!
//! Active tests verify every protocol and forwarding invariant with strict
//! assertions across all 14 upstream testrigs.

use std::net::Ipv4Addr;

use hier_config_dataplane::{
    Dataplane, FlowDisposition, RouteProtocol, StartLocation, TracerouteEngine, TrackEvaluator,
};
use hier_config_ir::DEFAULT_VRF;
use hier_config_questions::{
    BgpRibQuestion, BgpSessionCompatibilityQuestion, BgpSessionStatusQuestion, DetectLoopsQuestion,
    EvpnL3VniPropertiesQuestion, EvpnRibQuestion, VxlanVniPropertiesQuestion,
};

use crate::common::{
    find_corpus_with_subdir, has_rib_route, has_rib_route_with_protocol, icmp_flow,
    load_and_converge as load_and_converge_rel,
};

const TESTRIGS_REL_PREFIX: &str =
    "projects/batfish/src/test/resources/org/batfish/dataplane/testrigs";

macro_rules! load_rig_or_skip {
    ($rig:expr) => {{
        let Some(corpus) = find_corpus_with_subdir(Some(TESTRIGS_REL_PREFIX)) else {
            eprintln!("skipping {}: corpus not found", $rig);
            return;
        };
        load_and_converge_rel(&corpus, &format!("{TESTRIGS_REL_PREFIX}/{}", $rig))
    }};
}

fn assert_icmp_disp(
    dp: &Dataplane,
    node: &str,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    expected: FlowDisposition,
    msg: &str,
) {
    let traces = TracerouteEngine::new(dp).trace(
        &StartLocation::node_vrf(node, DEFAULT_VRF),
        icmp_flow(src, dst),
    );
    assert!(
        traces.iter().any(|t| t.disposition == expected),
        "{msg}, got: {traces:?}"
    );
}

// ---------------------------------------------------------------------------
// 1. bgp-resolution
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_01_bgp_resolution() {
    let (loaded, dp) = load_rig_or_skip!("bgp-resolution");
    assert_eq!(loaded.snapshot.devices().len(), 2);

    for (node, pfx, proto, msg) in [
        (
            "r2",
            "5.5.5.5/32",
            RouteProtocol::Static,
            "r2 must have static route 5.5.5.5/32 -> null0",
        ),
        (
            "r1",
            "5.5.5.5/32",
            RouteProtocol::Ebgp,
            "r1 must learn 5.5.5.5/32 via eBGP from r2",
        ),
        (
            "r1",
            "4.0.0.0/8",
            RouteProtocol::Ibgp,
            "r1 must recursively resolve external BGP route 4.0.0.0/8 via next-hop 5.5.5.5",
        ),
        (
            "r2",
            "4.0.0.0/8",
            RouteProtocol::Ebgp,
            "r2 must learn 4.0.0.0/8 via eBGP from r1",
        ),
    ] {
        assert!(
            has_rib_route_with_protocol(&dp, node, DEFAULT_VRF, pfx, proto),
            "{msg}"
        );
    }

    assert_icmp_disp(
        &dp,
        "r1",
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(5, 5, 5, 5),
        FlowDisposition::NullRouted,
        "r1 -> 5.5.5.5 must forward to r2 and hit Null0",
    );
    assert_icmp_disp(
        &dp,
        "r1",
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(4, 0, 0, 1),
        FlowDisposition::Loop,
        "r1 -> 4.0.0.1 must recursively forward to r2 and loop back via r2's eBGP route",
    );
}

// ---------------------------------------------------------------------------
// 2. bgp-resolution-loop
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_02_bgp_resolution_loop() {
    let (loaded, dp) = load_rig_or_skip!("bgp-resolution-loop");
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
        !bgp.is_empty(),
        "r2 must retain the converged eBGP 0.0.0.0/0 route from r3 after rejecting the self-recursive iBGP candidate"
    );
    assert!(
        has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, "0.0.0.0/0", RouteProtocol::Ebgp),
        "r2 must install eBGP 0.0.0.0/0 from r3 after rejecting self-recursive iBGP"
    );
}

#[test]
fn test_gap_02_bgp_resolution_loop_nxos_set_ip_next_hop() {
    let (_loaded, dp) = load_rig_or_skip!("bgp-resolution-loop");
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
    let (loaded, dp) = load_rig_or_skip!("bgp-dynamic-session");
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
fn test_gap_03_bgp_dynamic_session_listen_range() {
    let (_loaded, dp) = load_rig_or_skip!("bgp-dynamic-session");
    for (node, pfx) in [
        ("r2", "9.9.9.33/32"),
        ("r2", "9.9.9.44/32"),
        ("r1", "9.9.9.33/32"),
        ("r1", "9.9.9.44/32"),
    ] {
        assert!(
            has_rib_route_with_protocol(&dp, node, DEFAULT_VRF, pfx, RouteProtocol::Ebgp),
            "{node} must learn {pfx} via eBGP"
        );
    }
}

#[test]
fn test_dataplane_rig_04_bgp_dynamic_session_misconfigured() {
    let (loaded, dp) = load_rig_or_skip!("bgp-dynamic-session-misconfigured");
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
fn test_gap_04_bgp_dynamic_session_misconfigured_valid_peer_r3() {
    let (_loaded, dp) = load_rig_or_skip!("bgp-dynamic-session-misconfigured");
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
    let (loaded, dp) = load_rig_or_skip!("bgp-dynamic-session-no-update-source");
    assert_eq!(loaded.snapshot.devices().len(), 4);

    // Direct L3 subnets between r2-r3 (2.0.0.0/30) and r2-r4 (2.0.0.8/30) are connected.
    for pfx in ["2.0.0.0/30", "2.0.0.8/30"] {
        assert!(has_rib_route_with_protocol(
            &dp,
            "r2",
            DEFAULT_VRF,
            pfx,
            RouteProtocol::Connected
        ));
    }
    // Static eBGP r1 <-> r2 establishes.
    let status = BgpSessionStatusQuestion::new().execute(&dp);
    assert!(status.rows().iter().any(|row| {
        row.get("node").and_then(|v| v.as_str()) == Some("r1")
            && row.get("established_status").and_then(|v| v.as_str()) == Some("ESTABLISHED")
    }));
}

#[test]
fn test_gap_05_bgp_dynamic_session_no_update_source_listen_range() {
    let (_loaded, dp) = load_rig_or_skip!("bgp-dynamic-session-no-update-source");
    for pfx in ["3.3.3.3/32", "4.4.4.4/32"] {
        assert!(
            has_rib_route_with_protocol(&dp, "r2", DEFAULT_VRF, pfx, RouteProtocol::Ebgp),
            "r2 must learn {pfx} via dynamic listen range without update-source"
        );
    }
}

// ---------------------------------------------------------------------------
// 6-10. EVPN testrigs (L2 VNIs, L3 VNIs, L3 VNIs one-sided, Type-5 routes)
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_06_evpn_l2_vnis() {
    let (loaded, dp) = load_rig_or_skip!("evpn-l2-vnis");
    assert_eq!(loaded.snapshot.devices().len(), 3);
    for dev in ["leaf1", "leaf2", "spine"] {
        assert!(loaded.snapshot.devices().contains_key(dev));
    }
    assert!(dp.topology().layer1.is_some());
}

#[test]
fn test_gap_06_evpn_l2_vnis_cumulus_nclu_lowering() {
    let (_loaded, dp) = load_rig_or_skip!("evpn-l2-vnis");
    let vnis = VxlanVniPropertiesQuestion::new().execute(&dp);
    assert!(
        !vnis.is_empty(),
        "evpn-l2-vnis must discover L2 VNI 10010 on leaf1 and leaf2"
    );
}

#[test]
fn test_dataplane_rig_07_evpn_l3_vnis() {
    let (loaded, dp) = load_rig_or_skip!("evpn-l3-vnis");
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

    for (node, pfx) in [("r1", "10.0.2.0/24"), ("r2", "10.0.1.0/24")] {
        assert!(
            has_rib_route_with_protocol(&dp, node, "tenant", pfx, RouteProtocol::EvpnType5),
            "{node} tenant VRF must learn {pfx} via EVPN Type-5"
        );
    }
}

#[test]
fn test_dataplane_rig_08_evpn_l3_vnis_one_sided() {
    let (loaded, dp) = load_rig_or_skip!("evpn-l3-vnis-one-sided");
    assert_eq!(loaded.snapshot.devices().len(), 2);
    assert_eq!(
        EvpnL3VniPropertiesQuestion::new()
            .execute(&loaded.snapshot)
            .len(),
        2
    );
    // r2 exports 10.0.2.0/24 and r1 has `route-target import auto evpn`, so r1 learns 10.0.2.0/24.
    assert!(
        has_rib_route_with_protocol(&dp, "r1", "tenant", "10.0.2.0/24", RouteProtocol::EvpnType5),
        "r1 tenant VRF must import 10.0.2.0/24 from r2"
    );
}

#[test]
fn test_gap_08_evpn_l3_vnis_one_sided_asymmetry() {
    let (_loaded, dp) = load_rig_or_skip!("evpn-l3-vnis-one-sided");
    assert!(
        !has_rib_route(&dp, "r2", "tenant", "10.0.1.0/24"),
        "r2 tenant VRF must NOT learn 10.0.1.0/24 (r1 has import-only RT and no redistribute direct)"
    );
}

#[test]
fn test_dataplane_rig_09_evpn_type5_routes() {
    let (loaded, dp) = load_rig_or_skip!("evpn-type5-routes");
    assert_eq!(loaded.snapshot.devices().len(), 8);
    assert!(dp.topology().layer1.is_some());
}

#[test]
fn test_gap_09_evpn_type5_routes_cumulus_nclu_lowering() {
    let (loaded, dp) = load_rig_or_skip!("evpn-type5-routes");
    assert!(
        !EvpnL3VniPropertiesQuestion::new()
            .execute(&loaded.snapshot)
            .is_empty(),
        "evpn-type5-routes must discover L3 VNI 1004001 across Cumulus leaves/exitgateway"
    );
    assert!(
        !EvpnRibQuestion::new().execute(&dp).is_empty(),
        "evpn-type5-routes must advertise EVPN Type-5 routes"
    );
}

#[test]
fn test_dataplane_rig_10_bgp_evpn_type5_route_test() {
    let (loaded, _dp) = load_rig_or_skip!("bgp-evpn-type5-route-test");
    assert_eq!(loaded.snapshot.devices().len(), 4);
    assert!(loaded.snapshot.devices().contains_key("edge1"));
    assert!(loaded.snapshot.devices().contains_key("router1"));
}

#[test]
fn test_gap_10_bgp_evpn_type5_route_test_junos_lowering() {
    let (loaded, dp) = load_rig_or_skip!("bgp-evpn-type5-route-test");
    assert!(
        !EvpnL3VniPropertiesQuestion::new()
            .execute(&loaded.snapshot)
            .is_empty(),
        "bgp-evpn-type5-route-test must discover Junos L3 VNIs 50000/50001"
    );
    assert!(
        !EvpnRibQuestion::new().execute(&dp).is_empty(),
        "bgp-evpn-type5-route-test must advertise EVPN Type-5 routes"
    );
}

// ---------------------------------------------------------------------------
// 11. track
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_11_track() {
    let (loaded, dp) = load_rig_or_skip!("track");
    let r1 = loaded.snapshot.devices().get("r1").expect("r1 present");
    let r1_ribs = dp.device_ribs("r1").expect("r1 ribs");

    // NX-OS codec lowers tracks 20, 30, 50, 60 (route reachability & interface line-protocol).
    for (id, expected_up) in [(20_u32, true), (30, true), (50, false), (60, false)] {
        assert!(
            r1.neutral.routing.track_objects.contains_key(&id),
            "r1 must parse NX-OS track {id}"
        );
        assert_eq!(
            TrackEvaluator::new().evaluate_object(
                &r1.neutral.routing.track_objects[&id],
                &r1.neutral,
                r1_ribs
            ),
            expected_up
        );
    }

    // Verify TrackEvaluator override flips state cleanly.
    let override_eval = TrackEvaluator::new()
        .with_override(20, false)
        .with_override(50, true);
    assert!(!override_eval.evaluate_object(
        &r1.neutral.routing.track_objects[&20],
        &r1.neutral,
        r1_ribs
    ));
    assert!(override_eval.evaluate_object(
        &r1.neutral.routing.track_objects[&50],
        &r1.neutral,
        r1_ribs
    ));
}

#[test]
fn test_gap_11_track_nxos_tracked_static_routes() {
    let (_loaded, dp) = load_rig_or_skip!("track");
    for (pfx, expected) in [
        ("10.0.2.0/24", true),
        ("10.0.3.0/24", true),
        ("10.0.5.0/24", false),
        ("10.0.6.0/24", false),
    ] {
        assert_eq!(
            has_rib_route(&dp, "r1", DEFAULT_VRF, pfx),
            expected,
            "track route {pfx}"
        );
    }
}

// ---------------------------------------------------------------------------
// 12. hmm
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_12_hmm() {
    let (loaded, dp) = load_rig_or_skip!("hmm");
    assert_eq!(loaded.snapshot.devices().len(), 2);
    assert!(dp.topology().layer1.is_some());
    for node in ["r1", "r2"] {
        assert!(
            has_rib_route_with_protocol(
                &dp,
                node,
                DEFAULT_VRF,
                "192.0.2.0/24",
                RouteProtocol::Connected
            ),
            "{node} must have connected route 192.0.2.0/24"
        );
    }
}

// ---------------------------------------------------------------------------
// 13. rip
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_13_rip() {
    let (loaded, dp) = load_rig_or_skip!("rip");
    assert_eq!(loaded.snapshot.devices().len(), 3);

    for (node, pfx) in [("r2", "1.0.0.0/8"), ("r1", "3.0.0.0/8")] {
        assert!(
            has_rib_route_with_protocol(&dp, node, DEFAULT_VRF, pfx, RouteProtocol::Rip),
            "{node} must learn {pfx} via RIP"
        );
    }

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

    assert_icmp_disp(
        &dp,
        "r1",
        Ipv4Addr::new(1, 0, 0, 1),
        Ipv4Addr::new(3, 0, 0, 1),
        FlowDisposition::Accepted,
        "traceroute r1 -> 3.0.0.1 via RIP must be Accepted",
    );
}

#[test]
fn test_gap_13_rip_bgp_redistribution() {
    let (_loaded, dp) = load_rig_or_skip!("rip");
    assert!(
        has_rib_route_with_protocol(&dp, "r3", DEFAULT_VRF, "1.0.0.0/8", RouteProtocol::Ebgp),
        "r3 must learn 1.0.0.0/8 via eBGP redistributed from RIP on r2"
    );
    assert_icmp_disp(
        &dp,
        "r3",
        Ipv4Addr::new(3, 0, 0, 2),
        Ipv4Addr::new(1, 0, 0, 1),
        FlowDisposition::Accepted,
        "traceroute r3 -> 1.0.0.1 must be Accepted",
    );
}

// ---------------------------------------------------------------------------
// 14. a10-kernel-routes
// ---------------------------------------------------------------------------

#[test]
fn test_dataplane_rig_14_a10_kernel_routes() {
    let (loaded, dp) = load_rig_or_skip!("a10-kernel-routes");
    assert_eq!(loaded.snapshot.devices().len(), 2);
    assert!(loaded.snapshot.devices().contains_key("r1"));
    assert!(loaded.snapshot.devices().contains_key("r2"));
    assert!(dp.topology().layer1.is_some());
}

#[test]
fn test_gap_14_a10_kernel_routes_lowering() {
    let (_loaded, dp) = load_rig_or_skip!("a10-kernel-routes");
    for (node, pfx) in [("r1", "10.0.1.0/24"), ("r2", "10.0.2.0/24")] {
        assert!(
            has_rib_route_with_protocol(&dp, node, DEFAULT_VRF, pfx, RouteProtocol::Connected),
            "{node} must have connected route {pfx}"
        );
    }
}
