//! Integration and deterministic property tests for Plan #6 Phase 3:
//! - Sandboxed `modeling_coverage` & lazy `CanonicalInterfaceIndex` (`I-08`)
//! - Compact interned `Layer1Topology` / `Layer3Topology` CSR & `O(1)` underlay components (`I-07`)
//! - Hardened `try_prune_routed_link` & sound `SynthesizedTopology::try_apply_topology_delta` (`I-06`)

use crate::common::{access_iface, ip4, l1_bidir, ni, routed_iface, routed_iface1, v4};
use hier_config_core::Platform;
use hier_config_ir::{
    FhrpProtocol, FirstHopRedundancyGroup, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
    ResidualConfig, SourceProvenance, SwitchportMode, TrackKind, TrackObject, VxlanVniConfig,
};
use hier_config_topology::{
    DeviceSource, Layer1Topology, Layer3Topology, NetworkSnapshot, SynthesizedTopology,
    is_underlay_ip_reachable_fast,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

fn dev(ifaces: Vec<NeutralInterface>) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::default();
    for iface in ifaces {
        cfg.interfaces.insert(iface.name.to_string(), iface);
    }
    NeutralDeviceConfig::new(cfg, ResidualConfig::empty())
}

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % (bound as u64)).expect("bound fits in usize")
    }

    fn next_bool(&mut self, pct: usize) -> bool {
        self.next_usize(100) < pct
    }
}

#[test]
fn modeling_coverage_never_reads_device_source_file_path_from_disk() {
    let tmp_path = std::env::temp_dir().join("hier_config_phase3_sandbox_probe.cfg");
    let fake_disk_content = "line\n".repeat(75);
    std::fs::write(&tmp_path, &fake_disk_content).expect("write probe file");

    let mut snap = NetworkSnapshot::new()
        .with_device("r1", dev(vec![routed_iface1("Ethernet1", "10.0.0.1/30")]));
    // Register DeviceSource WITHOUT `with_raw_non_comment_lines` and WITHOUT `provenance.raw_config`.
    snap.set_device_source(
        "r1",
        DeviceSource::new(Platform::CiscoIos, tmp_path.to_string_lossy().into_owned()),
    );

    let cov = snap.modeling_coverage();
    let _ = std::fs::remove_file(&tmp_path);

    // Must NOT read the 75-line file from disk — falls back to `estimate_modeled_lines`.
    assert_ne!(cov.devices[0].total_lines, 75);
    assert_eq!(cov.devices[0].residual_lines, 0);
    assert!((cov.devices[0].coverage_pct - 100.0).abs() < 1e-6);
}

#[test]
fn modeling_coverage_precedence_provenance_then_source_lines_then_estimate() {
    // 1. DeviceSource::with_raw_non_comment_lines is used when provenance.raw_config is absent.
    let mut snap = NetworkSnapshot::new()
        .with_device("r1", dev(vec![routed_iface1("Ethernet1", "10.0.0.1/30")]));
    snap.set_device_source(
        "r1",
        DeviceSource::new(Platform::CiscoIos, "/nonexistent/r1.cfg").with_raw_non_comment_lines(42),
    );
    let cov1 = snap.modeling_coverage();
    assert_eq!(cov1.devices[0].total_lines, 42);
    assert_eq!(cov1.devices[0].modeled_lines, 42);

    // 2. provenance.raw_config takes precedence over DeviceSource::raw_non_comment_lines.
    let mut dev_with_prov = dev(vec![routed_iface1("Ethernet1", "10.0.0.1/30")]);
    dev_with_prov.provenance = Some(Arc::new(SourceProvenance {
        raw_config: Some(
            "! comment\nhostname r1\ninterface Ethernet1\n ip address 10.0.0.1/30\n".to_string(),
        ),
        ..SourceProvenance::default()
    }));
    let mut snap2 = NetworkSnapshot::new().with_device("r1", dev_with_prov);
    snap2.set_device_source(
        "r1",
        DeviceSource::new(Platform::CiscoIos, "/nonexistent/r1.cfg").with_raw_non_comment_lines(99),
    );
    let cov2 = snap2.modeling_coverage();
    assert_eq!(cov2.devices[0].total_lines, 3);
    assert_eq!(cov2.devices[0].modeled_lines, 3);
}

#[test]
fn canonical_interface_index_resolves_abbreviated_bare_slot_and_subif_parents() {
    let mut sub = routed_iface1("GigabitEthernet0/2.100", "10.100.0.1/30");
    sub.l2_mut().native_vlan = Some(100);

    let mut snap = NetworkSnapshot::new().with_device(
        "r1",
        dev(vec![
            routed_iface1("GigabitEthernet1/0/1", "10.0.0.1/30"),
            routed_iface1("Ethernet1/1", "10.0.1.1/30"),
            routed_iface1("Port-Channel1", "10.0.2.1/30"),
            sub,
        ]),
    );

    assert_eq!(
        snap.resolve_interface_name("r1", "Gi1/0/1"),
        Some("GigabitEthernet1/0/1")
    );
    assert_eq!(
        snap.resolve_interface_name("r1", "1/1"),
        Some("Ethernet1/1")
    );
    assert_eq!(
        snap.resolve_interface_name("r1", "Po1"),
        Some("Port-Channel1")
    );
    // Parent of enabled 802.1Q subinterface resolves via canonical index in `is_interface_enabled`.
    assert!(snap.is_interface_enabled(&ni("r1", "Gi0/2")));

    // Mutating devices via `devices_mut()` invalidates the cached canonical index cleanly.
    snap.devices_mut()
        .get_mut("r1")
        .expect("r1")
        .neutral
        .interfaces
        .insert(
            "TenGigabitEthernet1/0/9".to_string(),
            routed_iface1("TenGigabitEthernet1/0/9", "10.0.9.1/30"),
        );
    assert_eq!(
        snap.resolve_interface_name("r1", "Te1/0/9"),
        Some("TenGigabitEthernet1/0/9")
    );
}

#[test]
fn compact_layer1_layer3_and_synthesized_topology_json_schema_parity() {
    // Empty Layer1Topology and Layer3Topology serialize to exact `{}`.
    assert_eq!(
        serde_json::to_string(&Layer1Topology::new()).expect("serialize empty L1"),
        "{}"
    );
    assert_eq!(
        serde_json::to_string(&Layer3Topology::new()).expect("serialize empty L3"),
        "{}"
    );

    let l1 = l1_bidir(&[("r1", "Ethernet1", "r2", "Ethernet1")]);
    let snap = NetworkSnapshot::new()
        .with_device("r1", dev(vec![routed_iface1("Ethernet1", "10.0.0.1/30")]))
        .with_device("r2", dev(vec![routed_iface1("Ethernet1", "10.0.0.2/30")]))
        .with_layer1(l1);
    let topo = snap.synthesize();

    let json = serde_json::to_string(&topo).expect("serialize SynthesizedTopology");
    let decoded: SynthesizedTopology =
        serde_json::from_str(&json).expect("deserialize SynthesizedTopology");
    assert_eq!(topo, decoded);

    // Verify Layer1Topology and Layer3Topology JSON keys match exact wire schema.
    let l1_val = serde_json::to_value(topo.layer1.as_ref().expect("L1")).expect("L1 value");
    assert_eq!(l1_val.as_object().expect("L1 obj").len(), 1);
    assert!(l1_val.get("edges").is_some());

    let l3_val = serde_json::to_value(&topo.layer3).expect("L3 value");
    assert_eq!(l3_val.as_object().expect("L3 obj").len(), 1);
    assert!(l3_val.get("edges").is_some());

    // Deserialized topology rebuilds `endpoint_id`, CSR neighbors, and underlay components.
    assert!(decoded.endpoint_id(&ni("r1", "Ethernet1")).is_some());
    assert_eq!(
        decoded
            .l3_neighbors_in_vrf("r1", "Ethernet1", "default")
            .count(),
        1
    );
    assert!(decoded.is_underlay_ip_reachable("r1", "default", ip4(10, 0, 0, 2)));
}

#[test]
fn compact_csr_adjacency_vxlan_index_and_o1_underlay_components() {
    let mut r1 = dev(vec![
        routed_iface1("Ethernet1", "10.0.0.1/30"),
        routed_iface1("Loopback0", "192.0.2.1/32"),
    ]);
    r1.neutral.overlays_mut().vxlan_vnis.insert(
        10_000,
        VxlanVniConfig {
            source_interface: Some("Loopback0".to_string()),
            vtep_ip: Some(ip4(192, 0, 2, 1)),
            flood_vteps: BTreeSet::from([ip4(192, 0, 2, 3)]),
            ..VxlanVniConfig::l2(10_000, 10)
        },
    );
    let r2 = dev(vec![
        routed_iface1("Ethernet1", "10.0.0.2/30"),
        routed_iface1("Ethernet2", "10.0.1.1/30"),
    ]);
    let mut r3 = dev(vec![
        routed_iface1("Ethernet1", "10.0.1.2/30"),
        routed_iface1("Loopback0", "192.0.2.3/32"),
    ]);
    r3.neutral.overlays_mut().vxlan_vnis.insert(
        10_000,
        VxlanVniConfig {
            source_interface: Some("Loopback0".to_string()),
            vtep_ip: Some(ip4(192, 0, 2, 3)),
            flood_vteps: BTreeSet::from([ip4(192, 0, 2, 1)]),
            ..VxlanVniConfig::l2(10_000, 10)
        },
    );
    let r4 = dev(vec![routed_iface1("Loopback0", "192.0.2.4/32")]);

    let l1 = l1_bidir(&[
        ("r1", "Ethernet1", "r2", "Ethernet1"),
        ("r2", "Ethernet2", "r3", "Ethernet1"),
    ]);
    let scoped = l1.scoped_to_nodes(&BTreeSet::from(["r1".to_string(), "r2".to_string()]));
    assert_eq!(scoped.len(), 2);
    assert!(scoped.contains(&ni("r1", "Ethernet1"), &ni("r2", "Ethernet1")));
    assert!(!scoped.contains(&ni("r2", "Ethernet2"), &ni("r3", "Ethernet1")));

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("r3", r3)
        .with_device("r4", r4)
        .with_layer1(l1);
    let topo = snap.synthesize();

    // Zero-alloc CSR neighbor lookup and endpoint ID sharing.
    let ep_id = topo.endpoint_id(&ni("r2", "Ethernet1")).expect("ep id");
    assert_eq!(topo.endpoint_by_id(ep_id), Some(&ni("r2", "Ethernet1")));
    assert_eq!(topo.layer3.neighbors_by_id(ep_id).count(), 1);
    assert_eq!(topo.layer3.neighbors_of(&ni("r2", "Ethernet2")).count(), 1);
    assert_eq!(
        topo.l3_neighbors_in_vrf("r2", "Ethernet2", "default")
            .next()
            .expect("r3 neighbor")
            .node2,
        &ni("r3", "Ethernet1")
    );
    assert_eq!(
        topo.l3_neighbors_in_vrf("r2", "Ethernet2", "nonexistent")
            .count(),
        0
    );

    // Pre-indexed VXLAN lookup.
    assert_eq!(topo.vxlan_edges_from_node("r1").count(), 1);
    assert_eq!(topo.vxlan_edges_from_node("r3").count(), 1);
    assert_eq!(topo.vxlan_edges_from_node("r2").count(), 0);

    // O(1) VrfUnderlayComponents reachability: r1 <-> r3 connected via r2, r4 isolated.
    assert!(is_underlay_ip_reachable_fast(
        &topo.layer3,
        &topo.ip_owners,
        "r1",
        "default",
        ip4(192, 0, 2, 3)
    ));
    assert!(is_underlay_ip_reachable_fast(
        &topo.layer3,
        &topo.ip_owners,
        "r1",
        "default",
        ip4(192, 0, 2, 1)
    ));
    assert!(!is_underlay_ip_reachable_fast(
        &topo.layer3,
        &topo.ip_owners,
        "r1",
        "default",
        ip4(192, 0, 2, 4)
    ));
}

#[test]
fn try_prune_routed_link_bails_on_vxlan_vtep_ip_unnumbered_donor_and_fhrp_track() {
    // 1. VXLAN explicit `vtep_ip` without `source_interface`.
    let mut v1 = dev(vec![routed_iface1("Ethernet1", "10.0.0.1/30")]);
    v1.neutral.overlays_mut().vxlan_vnis.insert(
        5000,
        VxlanVniConfig {
            source_interface: None,
            vtep_ip: Some(ip4(10, 0, 0, 1)),
            flood_vteps: BTreeSet::from([ip4(10, 0, 0, 2)]),
            ..VxlanVniConfig::l2(5000, 50)
        },
    );
    let v2 = dev(vec![routed_iface1("Ethernet1", "10.0.0.2/30")]);
    let snap_vxlan = NetworkSnapshot::new()
        .with_device("v1", v1)
        .with_device("v2", v2);
    let topo_vxlan = snap_vxlan.synthesize();
    assert!(
        topo_vxlan
            .try_prune_routed_link(&snap_vxlan, "v1", "Ethernet1", "v2", "Ethernet1")
            .is_none(),
        "must bail when vxlan_vnis.vtep_ip matches pruned interface IP"
    );

    // 2. Another interface uses pruned interface as `unnumbered_donor`.
    let mut u_child = NeutralInterface::new("Ethernet2");
    u_child.l2_mut().mode = Some(SwitchportMode::Routed);
    u_child.l3_mut().unnumbered_donor = Some("Ethernet1".to_string());
    let u1 = dev(vec![routed_iface1("Ethernet1", "10.1.0.1/30"), u_child]);
    let u2 = dev(vec![routed_iface1("Ethernet1", "10.1.0.2/30")]);
    let snap_unnum = NetworkSnapshot::new()
        .with_device("u1", u1)
        .with_device("u2", u2);
    let topo_unnum = snap_unnum.synthesize();
    assert!(
        topo_unnum
            .try_prune_routed_link(&snap_unnum, "u1", "Ethernet1", "u2", "Ethernet1")
            .is_none(),
        "must bail when another interface uses pruned interface as unnumbered_donor"
    );

    // 3. FHRP track_object tracks the pruned interface.
    let mut fhrp_lan = routed_iface1("Ethernet2", "10.2.0.1/24");
    fhrp_lan
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 1,
            virtual_ip: ip4(10, 2, 0, 254),
            priority: 110,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    let mut t1 = dev(vec![routed_iface1("Ethernet1", "10.1.0.1/30"), fhrp_lan]);
    t1.neutral.routing_mut().track_objects.insert(
        1,
        TrackObject {
            id: 1,
            kind: TrackKind::InterfaceLineProtocol {
                interface: "Ethernet1".to_string(),
            },
            default_up: true,
        },
    );
    let t2 = dev(vec![routed_iface1("Ethernet1", "10.1.0.2/30")]);
    let snap_track = NetworkSnapshot::new()
        .with_device("t1", t1)
        .with_device("t2", t2);
    let topo_track = snap_track.synthesize();
    assert!(
        topo_track
            .try_prune_routed_link(&snap_track, "t1", "Ethernet1", "t2", "Ethernet1")
            .is_none(),
        "must bail when a track_object tracks the pruned interface"
    );
}

fn disable_iface(snap: &mut NetworkSnapshot, node: &str, iface: &str) {
    snap.devices_mut()
        .get_mut(node)
        .expect("device")
        .neutral
        .interfaces
        .get_mut(iface)
        .expect("interface")
        .enabled = Some(false);
}

#[test]
fn try_apply_topology_delta_handles_single_multi_link_and_node_failures() {
    let base = NetworkSnapshot::new()
        .with_device(
            "r1",
            dev(vec![
                routed_iface1("Ethernet1", "10.0.1.1/30"),
                routed_iface1("Ethernet2", "10.0.2.1/30"),
                routed_iface1("Loopback0", "192.0.2.1/32"),
            ]),
        )
        .with_device(
            "r2",
            dev(vec![
                routed_iface1("Ethernet1", "10.0.1.2/30"),
                routed_iface1("Ethernet2", "10.0.3.1/30"),
                routed_iface1("Loopback0", "192.0.2.2/32"),
            ]),
        )
        .with_device(
            "r3",
            dev(vec![
                routed_iface1("Ethernet1", "10.0.2.2/30"),
                routed_iface1("Ethernet2", "10.0.3.2/30"),
                routed_iface1("Loopback0", "192.0.2.3/32"),
            ]),
        );
    let base_topo = base.synthesize();

    // 1. No-op delta returns exact clone.
    let inc_noop = base_topo
        .try_apply_topology_delta(&base, &base)
        .expect("no-op delta");
    assert_eq!(inc_noop, base_topo);

    // 2. Multi-link failure (2 links down simultaneously).
    let mut multi_down = base.clone();
    for (n, i) in [
        ("r1", "Ethernet1"),
        ("r2", "Ethernet1"),
        ("r2", "Ethernet2"),
        ("r3", "Ethernet2"),
    ] {
        disable_iface(&mut multi_down, n, i);
    }
    let inc_multi = base_topo
        .try_apply_topology_delta(&base, &multi_down)
        .expect("multi-link delta fast path");
    assert_eq!(inc_multi, multi_down.synthesize());

    // 3. Full pure-L3 node failure (all interfaces on r2 down).
    let mut node_down = base.clone();
    for iface in node_down
        .devices_mut()
        .get_mut("r2")
        .unwrap()
        .neutral
        .interfaces
        .values_mut()
    {
        iface.enabled = Some(false);
    }
    let inc_node = base_topo
        .try_apply_topology_delta(&base, &node_down)
        .expect("pure-L3 node failure fast path");
    assert_eq!(inc_node, node_down.synthesize());

    // 4. L2 switchport change returns None (safe fallback).
    let mut l2_edit = base.clone();
    l2_edit
        .devices_mut()
        .get_mut("r1")
        .unwrap()
        .neutral
        .interfaces
        .insert("Ethernet3".to_string(), access_iface("Ethernet3", 10));
    assert!(
        base_topo
            .try_apply_topology_delta(&base, &l2_edit)
            .is_none()
    );

    // 5. Explicit L1-wired endpoint that participates in layer2 falls back safely to None.
    let base_l1 = base.with_layer1(l1_bidir(&[
        ("r1", "Ethernet1", "r2", "Ethernet1"),
        ("r1", "Ethernet2", "r3", "Ethernet1"),
        ("r2", "Ethernet2", "r3", "Ethernet2"),
    ]));
    let base_l1_topo = base_l1.synthesize();
    let mut l1_link_down = base_l1.clone();
    disable_iface(&mut l1_link_down, "r1", "Ethernet1");
    assert!(
        base_l1_topo
            .try_apply_topology_delta(&base_l1, &l1_link_down)
            .is_none()
    );
}

fn build_seeded_snapshot(rng: &mut SplitMix64, num_nodes: usize) -> NetworkSnapshot {
    let use_l1 = rng.next_bool(35);
    let use_multi_vrf = rng.next_bool(35);
    let mut snap = NetworkSnapshot::new();
    let mut l1 = Layer1Topology::new();
    let mut device_ifaces: Vec<Vec<NeutralInterface>> = (0..num_nodes)
        .map(|idx| {
            vec![routed_iface1(
                "Loopback0",
                &format!("192.0.2.{}/32", idx + 1),
            )]
        })
        .collect();

    let mut link_idx = 0usize;
    for a in 0..num_nodes {
        for b in (a + 1)..num_nodes {
            if !rng.next_bool(55) {
                continue;
            }
            link_idx += 1;
            let link_if = format!("Ethernet{link_idx}");
            if rng.next_bool(15) {
                device_ifaces[a].push(access_iface(&link_if, 10));
                device_ifaces[b].push(access_iface(&link_if, 10));
            } else {
                let octet = (link_idx % 200) + 1;
                let mut src_if = routed_iface(&link_if, &[&format!("10.{octet}.0.1/30")]);
                let mut dst_if = routed_iface(&link_if, &[&format!("10.{octet}.0.2/30")]);
                if use_multi_vrf && rng.next_bool(30) {
                    src_if.l3_mut().vrf = Some("VRF_A".to_string());
                    if rng.next_bool(70) {
                        dst_if.l3_mut().vrf = Some("VRF_A".to_string());
                    }
                }
                device_ifaces[a].push(src_if);
                device_ifaces[b].push(dst_if);
            }
            if use_l1 {
                l1.add_bidirectional_edge(
                    ni(&format!("n{a}"), &link_if),
                    ni(&format!("n{b}"), &link_if),
                );
            }
        }
    }

    for (idx, ifaces) in device_ifaces.into_iter().enumerate() {
        let mut d = dev(ifaces);
        if rng.next_bool(10)
            && let Some(first_eth) = d
                .neutral
                .interfaces
                .keys()
                .find(|k| k.starts_with("Ethernet"))
                .cloned()
        {
            d.neutral.routing_mut().track_objects.insert(
                1,
                TrackObject {
                    id: 1,
                    kind: TrackKind::InterfaceLineProtocol {
                        interface: first_eth,
                    },
                    default_up: true,
                },
            );
        }
        if rng.next_bool(10) {
            let last_octet = u8::try_from(idx + 1).expect("node idx fits u8");
            let vtep = IpAddr::V4(Ipv4Addr::new(192, 0, 2, last_octet));
            d.neutral.overlays_mut().vxlan_vnis.insert(
                1000,
                VxlanVniConfig {
                    source_interface: None,
                    vtep_ip: Some(vtep),
                    flood_vteps: BTreeSet::from([ip4(192, 0, 2, 1)]),
                    ..VxlanVniConfig::l2(1000, 10)
                },
            );
        }
        snap = snap.with_device(format!("n{idx}"), d);
    }
    if use_l1 {
        snap = snap.with_layer1(l1);
    }
    snap
}

fn mutate_seeded_snapshot(
    rng: &mut SplitMix64,
    base: &NetworkSnapshot,
    num_nodes: usize,
) -> NetworkSnapshot {
    let mut target = base.clone();
    let mode = rng.next_usize(10);
    if mode < 3 {
        let victim = format!("n{}", rng.next_usize(num_nodes));
        if let Some(d) = target.devices_mut().get_mut(&victim) {
            for iface in d.neutral.interfaces.values_mut() {
                iface.enabled = Some(false);
            }
        }
    } else if mode < 8 {
        let kills = 1 + rng.next_usize(3);
        for _ in 0..kills {
            let victim = format!("n{}", rng.next_usize(num_nodes));
            if let Some(d) = target.devices_mut().get_mut(&victim) {
                let keys: Vec<String> = d.neutral.interfaces.keys().cloned().collect();
                if !keys.is_empty() {
                    let k = &keys[rng.next_usize(keys.len())];
                    if let Some(iface) = d.neutral.interfaces.get_mut(k) {
                        iface.enabled = Some(false);
                    }
                }
            }
        }
    } else {
        let victim = format!("n{}", rng.next_usize(num_nodes));
        if let Some(d) = target.devices_mut().get_mut(&victim)
            && let Some(iface) = d.neutral.interfaces.get_mut("Loopback0")
        {
            iface.l3_mut().ipv4_addresses = vec![v4("198.51.100.1/32")];
        }
    }
    target
}

#[test]
fn try_apply_topology_delta_property_oracle_1000_seeded_mutations() {
    let mut rng = SplitMix64::new(0x5048_4153_4533_0006);
    let mut fast_path_hits = 0usize;
    let mut fallbacks = 0usize;

    for case in 0..1000 {
        let num_nodes = 3 + rng.next_usize(4);
        let snap = build_seeded_snapshot(&mut rng, num_nodes);
        let base_topo = snap.synthesize();
        let target = mutate_seeded_snapshot(&mut rng, &snap, num_nodes);

        if let Some(inc) = base_topo.try_apply_topology_delta(&snap, &target) {
            fast_path_hits += 1;
            let expected = target.synthesize();
            assert_eq!(
                inc, expected,
                "incremental topology delta diverged from full synthesize on seed case {case}"
            );
        } else {
            fallbacks += 1;
        }
    }

    assert!(
        fast_path_hits > 300,
        "expected substantial fast-path hits, got {fast_path_hits}"
    );
    assert!(
        fallbacks > 100,
        "expected safe fallbacks on L2/VXLAN/track/IP edits, got {fallbacks}"
    );
}
