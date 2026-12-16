//! Metamorphic verification suite asserting semantics-preserving transformations
//! yield identical dataplane reachability and epistemic verdicts.
//!
//! These invariants test the engine without relying on hand-written expected
//! tables: if two configurations are semantically equivalent, their compiled
//! symbolic ROBDD reachability sets must be identical.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    BddArena, BddId, Dataplane, FlowDisposition, HeaderSpace, Ipv4Prefix, StartLocation,
    SymbolicReachabilityEngine,
};
use hier_config_ir::RenderMode;
use hier_config_questions::{EpistemicVerdict, UnknownsLedger};
use hier_config_topology::NetworkSnapshot;

fn build_snapshot(devices: &[(&str, Platform, &str)]) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();
    for &(name, platform, cfg) in devices {
        let tree = Tree::from_str(platform, cfg).expect("parse vendor config");
        let dev = lower_tree(&tree).expect("lower vendor config");
        snap = snap.with_device(name.to_string(), dev);
    }
    snap
}

fn reachability_bdd_fingerprint(
    snap: &NetworkSnapshot,
    start: &StartLocation,
    dst_prefix: Ipv4Prefix,
) -> BTreeMap<FlowDisposition, bool> {
    let dp = Dataplane::from_snapshot(snap);
    let mut arena = BddArena::new();
    let ipv4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("encode ipv4");
    let dst = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, dst_prefix).expect("encode dst");
    let constraint = arena.and(ipv4, dst).expect("and constraint");

    let engine = SymbolicReachabilityEngine::new(&dp);
    let result = engine
        .reachability(&mut arena, start, constraint)
        .expect("symbolic reachability");

    result
        .dispositions()
        .iter()
        .map(|(&disp, &bdd)| (disp, bdd != BddId::FALSE))
        .collect()
}

fn assert_same_bdd(
    snap_a: &NetworkSnapshot,
    snap_b: &NetworkSnapshot,
    start: &StartLocation,
    dst_prefix: Ipv4Prefix,
    label: &str,
) {
    let dp_a = Dataplane::from_snapshot(snap_a);
    let dp_b = Dataplane::from_snapshot(snap_b);
    let mut arena = BddArena::new();
    let ipv4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("encode ipv4");
    let dst = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, dst_prefix).expect("encode dst");
    let constraint = arena.and(ipv4, dst).expect("and constraint");

    let res_a = SymbolicReachabilityEngine::new(&dp_a)
        .reachability(&mut arena, start, constraint)
        .expect("reachability A");
    let res_b = SymbolicReachabilityEngine::new(&dp_b)
        .reachability(&mut arena, start, constraint)
        .expect("reachability B");

    assert_eq!(
        res_a.dispositions(),
        res_b.dispositions(),
        "metamorphic invariant failed for {label}: BDD dispositions diverged"
    );
}

#[test]
fn metamorphic_reordering_non_overlapping_acl_lines_preserves_bdd() {
    let r2_cfg = concat!(
        "hostname r2\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 203.0.113.1 255.255.255.255\n",
    );

    let r1_order_a = concat!(
        "hostname r1\n",
        "ip access-list extended EDGE_OUT\n",
        " permit tcp any host 203.0.113.1 eq 443\n",
        " permit tcp any host 203.0.113.1 eq 80\n",
        " permit icmp any host 203.0.113.1\n",
        " deny ip any any\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " ip access-group EDGE_OUT out\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );

    // Non-overlapping permit lines reordered arbitrarily; final deny unchanged.
    let r1_order_b = concat!(
        "hostname r1\n",
        "ip access-list extended EDGE_OUT\n",
        " permit icmp any host 203.0.113.1\n",
        " permit tcp any host 203.0.113.1 eq 80\n",
        " permit tcp any host 203.0.113.1 eq 443\n",
        " deny ip any any\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " ip access-group EDGE_OUT out\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );

    let snap_a = build_snapshot(&[
        ("r1", Platform::CiscoIos, r1_order_a),
        ("r2", Platform::CiscoIos, r2_cfg),
    ]);
    let snap_b = build_snapshot(&[
        ("r1", Platform::CiscoIos, r1_order_b),
        ("r2", Platform::CiscoIos, r2_cfg),
    ]);

    assert_same_bdd(
        &snap_a,
        &snap_b,
        &StartLocation::node_vrf("r1", "default"),
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("prefix"),
        "non-overlapping ACL reorder",
    );
}

#[test]
fn metamorphic_consistent_vrf_and_acl_renaming_preserves_bdd() {
    let r1_orig = concat!(
        "hostname r1\n",
        "vrf definition CORP\n",
        " address-family ipv4\n",
        "ip access-list extended ACL_ALPHA\n",
        " permit tcp any 203.0.113.0 0.0.0.255 eq 443\n",
        " deny ip any any\n",
        "interface GigabitEthernet0/0\n",
        " vrf forwarding CORP\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " ip access-group ACL_ALPHA out\n",
        " no shutdown\n",
        "ip route vrf CORP 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let r2_orig = concat!(
        "hostname r2\n",
        "vrf definition CORP\n",
        " address-family ipv4\n",
        "interface GigabitEthernet0/0\n",
        " vrf forwarding CORP\n",
        " ip address 192.0.2.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " vrf forwarding CORP\n",
        " ip address 203.0.113.1 255.255.255.255\n",
    );

    let r1_renamed = r1_orig
        .replace("CORP", "TENANT_Z")
        .replace("ACL_ALPHA", "ACL_OMEGA");
    let r2_renamed = r2_orig.replace("CORP", "TENANT_Z");

    let snap_a = build_snapshot(&[
        ("r1", Platform::CiscoIos, r1_orig),
        ("r2", Platform::CiscoIos, r2_orig),
    ]);
    let snap_b = build_snapshot(&[
        ("r1", Platform::CiscoIos, &r1_renamed),
        ("r2", Platform::CiscoIos, &r2_renamed),
    ]);

    let dp_a = Dataplane::from_snapshot(&snap_a);
    let dp_b = Dataplane::from_snapshot(&snap_b);
    let mut arena = BddArena::new();
    let ipv4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("ipv4");
    let dst = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("prefix"),
    )
    .expect("dst");
    let constraint = arena.and(ipv4, dst).expect("and");

    let res_a = SymbolicReachabilityEngine::new(&dp_a)
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("r1", "CORP"),
            constraint,
        )
        .expect("reachability A");
    let res_b = SymbolicReachabilityEngine::new(&dp_b)
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("r1", "TENANT_Z"),
            constraint,
        )
        .expect("reachability B");

    assert_eq!(
        res_a.dispositions(),
        res_b.dispositions(),
        "VRF and ACL rename must produce identical BDDs"
    );
}

#[test]
fn metamorphic_splitting_static_route_prefix_preserves_bdd() {
    let r2_cfg = concat!(
        "hostname r2\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 198.51.100.1 255.255.255.0\n",
        "interface Loopback1\n",
        " ip address 198.51.101.1 255.255.255.0\n",
    );

    let r1_combined = concat!(
        "hostname r1\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " no shutdown\n",
        "ip route 198.51.100.0 255.255.254.0 192.0.2.2\n",
    );

    let r1_split = concat!(
        "hostname r1\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " no shutdown\n",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.2\n",
        "ip route 198.51.101.0 255.255.255.0 192.0.2.2\n",
    );

    let snap_a = build_snapshot(&[
        ("r1", Platform::CiscoIos, r1_combined),
        ("r2", Platform::CiscoIos, r2_cfg),
    ]);
    let snap_b = build_snapshot(&[
        ("r1", Platform::CiscoIos, r1_split),
        ("r2", Platform::CiscoIos, r2_cfg),
    ]);

    assert_same_bdd(
        &snap_a,
        &snap_b,
        &StartLocation::node_vrf("r1", "default"),
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 23).expect("prefix"),
        "splitting /23 into two /24 routes",
    );
}

#[test]
fn metamorphic_vendor_round_trip_preserves_dataplane_reachability() {
    let ios_r1 = concat!(
        "hostname r1\n",
        "ip access-list extended OUT_FILTER\n",
        " permit tcp any 203.0.113.0 0.0.0.255 eq 443\n",
        " deny ip any any\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " ip access-group OUT_FILTER out\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let eos_r2 = concat!(
        "hostname r2\n",
        "interface Ethernet1\n",
        " no switchport\n",
        " ip address 192.0.2.2/30\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 203.0.113.1/32\n",
    );

    let snap_orig = build_snapshot(&[
        ("r1", Platform::CiscoIos, ios_r1),
        ("r2", Platform::AristaEos, eos_r2),
    ]);

    // Round-trip both devices: Vendor -> Neutral -> Vendor -> Neutral.
    let mut snap_rt = NetworkSnapshot::new();
    for (name, platform) in [("r1", Platform::CiscoIos), ("r2", Platform::AristaEos)] {
        let dev = snap_orig.device(name).expect("orig device");
        let rendered = render_tree(dev, platform, RenderMode::Strict).expect("render strict");
        let reparsed = lower_tree(&rendered.tree).expect("re-lower rendered tree");
        snap_rt = snap_rt.with_device(name.to_string(), reparsed);
    }

    assert_same_bdd(
        &snap_orig,
        &snap_rt,
        &StartLocation::node_vrf("r1", "default"),
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("prefix"),
        "IOS + EOS bidirectional round-trip",
    );
}

#[test]
fn metamorphic_benign_residuals_preserve_bdd_and_proven_verdict() {
    let base_r1 = concat!(
        "hostname r1\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let with_benign = concat!(
        "hostname r1\n",
        "ntp server 198.51.100.5\n",
        "logging host 198.51.100.6\n",
        "interface GigabitEthernet0/0\n",
        " description Core transit link\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let with_critical = concat!(
        "hostname r1\n",
        "ip multicast-routing\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " ip pim sparse-mode\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let r2 = concat!(
        "hostname r2\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 203.0.113.1 255.255.255.255\n",
    );

    let snap_base = build_snapshot(&[
        ("r1", Platform::CiscoIos, base_r1),
        ("r2", Platform::CiscoIos, r2),
    ]);
    let snap_benign = build_snapshot(&[
        ("r1", Platform::CiscoIos, with_benign),
        ("r2", Platform::CiscoIos, r2),
    ]);
    let snap_critical = build_snapshot(&[
        ("r1", Platform::CiscoIos, with_critical),
        ("r2", Platform::CiscoIos, r2),
    ]);

    let dst = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("prefix");
    let start = StartLocation::node_vrf("r1", "default");
    assert_same_bdd(
        &snap_base,
        &snap_benign,
        &start,
        dst,
        "benign management residual invariance",
    );
    assert!(
        reachability_bdd_fingerprint(&snap_benign, &start, dst)
            .get(&FlowDisposition::Accepted)
            .copied()
            .unwrap_or(false)
    );

    assert_eq!(
        UnknownsLedger::for_snapshot(&snap_benign).verdict,
        EpistemicVerdict::Proven
    );
    assert_eq!(
        UnknownsLedger::for_snapshot(&snap_critical).verdict,
        EpistemicVerdict::Unverifiable
    );
}
