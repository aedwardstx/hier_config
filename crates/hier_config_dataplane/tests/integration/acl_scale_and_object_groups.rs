//! Phase 8 tests: self-contained `CanonicalAcl` packing & lossless round-trip,
//! fleet-scale `AclStore` / `NetworkSnapshot` deduplication (250M deployed lines),
//! and linear non-expanding 3D object-group FDD & BDD compilation.

use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

use hier_config_dataplane::{
    BddArena, FddArena, Flow, HeaderSpace, TcpFlags as HsTcpFlags, compile_acl_to_bdds_with_config,
    test_filter_with_config,
};
use hier_config_ir::{
    AclAction, AclLine, AclStore, CanonicalIpv4Acl, CanonicalIpv6Acl, IpAccessList, IpProtocol,
    Ipv4Prefix, Ipv6AccessList, Ipv6AclLine, Ipv6Prefix, NetworkObjectGroup, NeutralConfig,
    NeutralDeviceConfig, PackedIpv4AclLine, PackedIpv6AclLine, PortRange, ServiceObjectEntry,
    ServiceObjectGroup, TcpFlags,
};
use hier_config_topology::NetworkSnapshot;

const _: () = assert!(size_of::<PackedIpv4AclLine>() <= 32);
const _: () = assert!(size_of::<PackedIpv6AclLine>() <= 56);

fn v4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn v6(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

const fn tcp_flow(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: HsTcpFlags::from_bits(TcpFlags::SYN),
    }
}

fn udp_flow(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 17,
        src_port: 50000,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: HsTcpFlags::default(),
    }
}

fn sample_ipv4_acl() -> IpAccessList {
    IpAccessList {
        name: "EDGE_INBOUND_V4".to_string(),
        lines: vec![
            AclLine {
                name: Some("allow-corp-https".to_string()),
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: Some(v4("192.0.2.1/24")),
                dst_prefix: Some(v4("198.51.100.10/32")),
                src_ports: vec![
                    PortRange::new(1024, 65535).expect("valid range"),
                    PortRange::single(443),
                ],
                dst_ports: vec![
                    PortRange::single(443),
                    PortRange::new(8443, 8444).expect("valid range"),
                ],
                tcp_flags: Some(TcpFlags::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN)),
                icmp_type: None,
                icmp_code: None,
                log: true,
                src_object_group: Some("CORP_NETS".to_string()),
                dst_object_group: Some("WEB_VIP_NETS".to_string()),
                service_object_group: Some("WEB_SERVICES".to_string()),
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
            AclLine {
                name: Some("allow-ping".to_string()),
                sequence: Some(20),
                action: AclAction::Permit,
                protocol: IpProtocol::Icmp,
                src_prefix: None,
                dst_prefix: Some(v4("203.0.113.0/24")),
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: Some(8),
                icmp_code: Some(0),
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
            AclLine {
                name: None,
                sequence: Some(30),
                action: AclAction::Deny,
                protocol: IpProtocol::Any,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: true,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
        ],
    }
}

#[test]
fn packed_acl_line_sizes_and_lossless_round_trip() {
    assert!(size_of::<PackedIpv4AclLine>() <= 32);
    assert!(size_of::<PackedIpv6AclLine>() <= 56);

    let ipv4_acl = sample_ipv4_acl();
    let canonical_v4 = CanonicalIpv4Acl::from_ip_access_list(&ipv4_acl);
    assert_eq!(canonical_v4.len(), 3);
    assert_eq!(canonical_v4.to_ip_access_list(), ipv4_acl);

    let ipv6_acl = Ipv6AccessList {
        name: "EDGE_INBOUND_V6".to_string(),
        lines: vec![
            Ipv6AclLine {
                name: Some("junos-term-v6-https".to_string()),
                sequence: Some(100),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: Some(v6("2001:db8:1::1/48")),
                dst_prefix: Some(v6("2001:db8:2::10/128")),
                src_ports: vec![PortRange::new(1024, 65535).expect("valid range")],
                dst_ports: vec![PortRange::single(443), PortRange::single(8443)],
                tcp_flags: Some(TcpFlags::require_all(TcpFlags::ACK)),
                icmp_type: None,
                icmp_code: None,
                log: true,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
            Ipv6AclLine {
                name: Some("junos-term-v6-nd".to_string()),
                sequence: Some(200),
                action: AclAction::Permit,
                protocol: IpProtocol::Icmpv6,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: Some(135),
                icmp_code: Some(0),
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
        ],
    };

    let canonical_v6 = CanonicalIpv6Acl::from_ipv6_access_list(&ipv6_acl);
    assert_eq!(canonical_v6.len(), 2);
    assert_eq!(canonical_v6.to_ipv6_access_list(), ipv6_acl);
}

#[test]
fn fleet_scale_250m_deployed_lines_dedup_under_50_mib() {
    const NUM_TEMPLATES: usize = 100;
    const LINES_PER_TEMPLATE: usize = 5_000;
    const TOTAL_BINDINGS: usize = 50_000;
    const MAX_INTERNED_BYTES: usize = 50 * 1024 * 1024;

    let dst_pfx = v4("198.51.100.0/24");
    let templates: Vec<IpAccessList> = std::thread::scope(|s| {
        let chunks = 8usize;
        let per = NUM_TEMPLATES.div_ceil(chunks);
        let handles: Vec<_> = (0..chunks)
            .map(|c| {
                let start = c * per;
                let end = ((c + 1) * per).min(NUM_TEMPLATES);
                s.spawn(move || {
                    (start..end)
                        .map(|t| {
                            let mut lines = Vec::with_capacity(LINES_PER_TEMPLATE);
                            let t_octet = u8::try_from(t % 250).expect("fits u8");
                            for i in 0..LINES_PER_TEMPLATE {
                                let seq = u32::try_from((i + 1) * 10).expect("fits u32");
                                let hi = u8::try_from((i >> 8) & 0xFF).expect("fits u8");
                                let lo = u8::try_from(i & 0xFF).expect("fits u8");
                                let port = u16::try_from(1024 + (i % 1000)).expect("fits u16");
                                lines.push(AclLine {
                                    name: None,
                                    sequence: Some(seq),
                                    action: if i % 10 == 9 {
                                        AclAction::Deny
                                    } else {
                                        AclAction::Permit
                                    },
                                    protocol: IpProtocol::Tcp,
                                    src_prefix: Some(
                                        Ipv4Prefix::new(Ipv4Addr::new(10, t_octet, hi, lo), 32)
                                            .expect("valid prefix"),
                                    ),
                                    dst_prefix: Some(dst_pfx),
                                    src_ports: Vec::new(),
                                    dst_ports: vec![PortRange::single(port)],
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
                                });
                            }
                            IpAccessList {
                                name: format!("CORP_TEMPLATE_{t:03}"),
                                lines,
                            }
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("template worker"))
            .collect()
    });

    let mut store = AclStore::new();
    let canonical_templates: Vec<Arc<CanonicalIpv4Acl>> =
        templates.iter().map(|tpl| store.intern_ipv4(tpl)).collect();

    assert_eq!(store.unique_count(), NUM_TEMPLATES);
    assert!(
        store.total_interned_bytes() < MAX_INTERNED_BYTES,
        "expected < 50 MiB interned bytes, got {} bytes",
        store.total_interned_bytes()
    );

    let mut snapshot = NetworkSnapshot::new();
    // First 200 bindings intern raw `IpAccessList`s (verifying full content-addressed dedup
    // across 2x copies of all 100 templates), then remaining bindings attach canonical handles
    // to reach 50,000 bindings x 5,000 lines = 250M deployed lines cleanly in debug builds.
    for binding_idx in 0..TOTAL_BINDINGS {
        let tpl_idx = binding_idx % NUM_TEMPLATES;
        let device_name = format!("edge-{binding_idx:05}");
        let arc = if binding_idx < NUM_TEMPLATES * 2 {
            snapshot.intern_ipv4_acl(device_name, &templates[tpl_idx])
        } else {
            snapshot.intern_canonical_ipv4_acl(device_name, &canonical_templates[tpl_idx])
        };
        assert_eq!(arc.content_hash, canonical_templates[tpl_idx].content_hash);
    }

    let stats = snapshot.acl_memory_stats();
    assert_eq!(snapshot.acl_store().unique_count(), NUM_TEMPLATES);
    assert_eq!(stats.unique_acls, NUM_TEMPLATES);
    assert_eq!(stats.total_bindings, TOTAL_BINDINGS);
    assert_eq!(
        stats.total_deployed_lines,
        TOTAL_BINDINGS * LINES_PER_TEMPLATE
    );
    assert_eq!(stats.unique_lines, NUM_TEMPLATES * LINES_PER_TEMPLATE);
    assert!(
        stats.interned_bytes < MAX_INTERNED_BYTES,
        "expected snapshot interned bytes < 50 MiB, got {} bytes",
        stats.interned_bytes
    );

    // Also verify `intern_device_acls()` deduplicates devices stored in the snapshot.
    let mut dev_a = NeutralConfig::new();
    dev_a
        .security_mut()
        .ipv4_acls
        .insert(templates[0].name.clone(), templates[0].clone());
    let mut dev_b = NeutralConfig::new();
    dev_b
        .security_mut()
        .ipv4_acls
        .insert(templates[0].name.clone(), templates[0].clone());

    let mut dev_snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(dev_a))
        .with_device("r2", NeutralDeviceConfig::from_model(dev_b));
    let dev_stats = dev_snap.intern_device_acls();
    assert_eq!(dev_stats.unique_acls, 1);
    assert_eq!(dev_stats.total_bindings, 2);
    let r1_acl = dev_snap
        .interned_ipv4_acl("r1", &templates[0].name)
        .expect("r1 acl");
    let r2_acl = dev_snap
        .interned_ipv4_acl("r2", &templates[0].name)
        .expect("r2 acl");
    assert!(Arc::ptr_eq(r1_acl, r2_acl));
}

fn build_3d_object_group_config() -> (NeutralConfig, IpAccessList) {
    let mut cfg = NeutralConfig::new();

    // 1,000 source /32 hosts
    let mut src_group = NetworkObjectGroup::new("SRC_1000");
    for i in 0u32..1_000 {
        let third = u8::try_from((i >> 8) & 0xFF).expect("fits u8");
        let fourth = u8::try_from(i & 0xFF).expect("fits u8");
        src_group
            .prefixes
            .push(Ipv4Prefix::new(Ipv4Addr::new(10, 10, third, fourth), 32).expect("valid prefix"));
    }
    cfg.security_mut()
        .network_object_groups
        .insert("SRC_1000".to_string(), Arc::new(src_group));

    // 1,000 destination /32 hosts
    let mut dst_group = NetworkObjectGroup::new("DST_1000");
    for i in 0u32..1_000 {
        let third = u8::try_from((i >> 8) & 0xFF).expect("fits u8");
        let fourth = u8::try_from(i & 0xFF).expect("fits u8");
        dst_group
            .prefixes
            .push(Ipv4Prefix::new(Ipv4Addr::new(10, 20, third, fourth), 32).expect("valid prefix"));
    }
    cfg.security_mut()
        .network_object_groups
        .insert("DST_1000".to_string(), Arc::new(dst_group));

    // 100 service entries (50 TCP ports + 50 UDP ports) -> 1,000 x 1,000 x 100 = 100M combinations
    let mut service_group = ServiceObjectGroup::new("SVC_100");
    for p in 0u16..50 {
        service_group.entries.push(ServiceObjectEntry {
            protocol: IpProtocol::Tcp,
            dst_ports: vec![PortRange::single(8000 + p)],
            ..ServiceObjectEntry::default()
        });
    }
    for p in 0u16..50 {
        service_group.entries.push(ServiceObjectEntry {
            protocol: IpProtocol::Udp,
            dst_ports: vec![PortRange::single(9000 + p)],
            ..ServiceObjectEntry::default()
        });
    }
    cfg.security_mut()
        .service_object_groups
        .insert("SVC_100".to_string(), Arc::new(service_group));

    let acl = IpAccessList {
        name: "HUGE_3D_OG".to_string(),
        lines: vec![
            AclLine {
                name: Some("deny-canary".to_string()),
                sequence: Some(10),
                action: AclAction::Deny,
                protocol: IpProtocol::Tcp,
                src_prefix: Some(v4("10.10.0.5/32")),
                dst_prefix: Some(v4("10.20.0.5/32")),
                src_ports: Vec::new(),
                dst_ports: vec![PortRange::single(8005)],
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
            },
            AclLine {
                name: Some("permit-3d-matrix".to_string()),
                sequence: Some(20),
                action: AclAction::Permit,
                protocol: IpProtocol::Any,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: Some("SRC_1000".to_string()),
                dst_object_group: Some("DST_1000".to_string()),
                service_object_group: Some("SVC_100".to_string()),
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
        ],
    };
    (cfg, acl)
}

#[test]
fn non_expanding_3d_object_group_100m_combinations_fdd_and_concrete_agreement() {
    let (cfg, acl) = build_3d_object_group_config();

    let start = Instant::now();
    let mut fdd_arena = FddArena::new();
    let compiled = fdd_arena.compile_ipv4_acl_with_config(&cfg, &acl);
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_millis() < 100,
        "100M virtual combination 3D object-group compilation took {elapsed:?}, expected < 100ms"
    );

    let probe_flows = [
        // Permitted TCP in middle of all 3 groups
        tcp_flow(
            Ipv4Addr::new(10, 10, 1, 200),
            Ipv4Addr::new(10, 20, 2, 100),
            54321,
            8025,
        ),
        // Permitted UDP at boundary of all 3 groups (index 999 = 3*256 + 231)
        udp_flow(
            Ipv4Addr::new(10, 10, 3, 231),
            Ipv4Addr::new(10, 20, 3, 231),
            9049,
        ),
        // Denied by earlier canary rule
        tcp_flow(
            Ipv4Addr::new(10, 10, 0, 5),
            Ipv4Addr::new(10, 20, 0, 5),
            40000,
            8005,
        ),
        // Src outside SRC_1000 (index 1000 = 3*256 + 232)
        tcp_flow(
            Ipv4Addr::new(10, 10, 3, 232),
            Ipv4Addr::new(10, 20, 0, 1),
            40000,
            8000,
        ),
        // Dst outside DST_1000
        tcp_flow(
            Ipv4Addr::new(10, 10, 0, 1),
            Ipv4Addr::new(10, 20, 3, 232),
            40000,
            8000,
        ),
        // Port outside SVC_100
        tcp_flow(
            Ipv4Addr::new(10, 10, 0, 1),
            Ipv4Addr::new(10, 20, 0, 1),
            40000,
            8050,
        ),
        // Wrong protocol for port
        udp_flow(
            Ipv4Addr::new(10, 10, 0, 1),
            Ipv4Addr::new(10, 20, 0, 1),
            8000,
        ),
    ];

    for flow in probe_flows {
        let concrete = test_filter_with_config(&cfg, &acl, flow);
        let fdd_permit = fdd_arena.eval(compiled.permit, flow);
        let fdd_deny = fdd_arena.eval(compiled.deny, flow);
        assert_ne!(
            fdd_permit, fdd_deny,
            "permit and deny must partition IPv4 for {flow:?}"
        );
        assert_eq!(
            fdd_permit,
            concrete.action == AclAction::Permit,
            "FDD vs concrete mismatch for {flow:?}"
        );
    }
}

fn build_cyclic_object_group_config() -> (NeutralConfig, IpAccessList) {
    let mut cfg = NeutralConfig::new();

    // Mutual cycle: NET_A -> NET_B -> NET_A
    cfg.security_mut().network_object_groups.insert(
        "NET_A".to_string(),
        Arc::new(NetworkObjectGroup {
            name: "NET_A".to_string(),
            prefixes: vec![v4("192.0.2.0/24")],
            ipv6_prefixes: Vec::new(),
            fqdns: Vec::new(),
            nested_groups: vec!["NET_B".to_string()],
        }),
    );
    cfg.security_mut().network_object_groups.insert(
        "NET_B".to_string(),
        Arc::new(NetworkObjectGroup {
            name: "NET_B".to_string(),
            prefixes: vec![v4("198.51.100.0/24")],
            ipv6_prefixes: Vec::new(),
            fqdns: Vec::new(),
            nested_groups: vec!["NET_A".to_string()],
        }),
    );
    // Pure empty cycle: EMPTY_A -> EMPTY_B -> EMPTY_A
    cfg.security_mut().network_object_groups.insert(
        "EMPTY_A".to_string(),
        Arc::new(NetworkObjectGroup {
            name: "EMPTY_A".to_string(),
            prefixes: Vec::new(),
            ipv6_prefixes: Vec::new(),
            fqdns: Vec::new(),
            nested_groups: vec!["EMPTY_B".to_string()],
        }),
    );
    cfg.security_mut().network_object_groups.insert(
        "EMPTY_B".to_string(),
        Arc::new(NetworkObjectGroup {
            name: "EMPTY_B".to_string(),
            prefixes: Vec::new(),
            ipv6_prefixes: Vec::new(),
            fqdns: Vec::new(),
            nested_groups: vec!["EMPTY_A".to_string()],
        }),
    );

    // Cyclic service group: SVC_A -> SVC_B -> SVC_A
    cfg.security_mut().service_object_groups.insert(
        "SVC_A".to_string(),
        Arc::new(ServiceObjectGroup {
            name: "SVC_A".to_string(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                dst_ports: vec![PortRange::single(443)],
                ..ServiceObjectEntry::default()
            }],
            nested_groups: vec!["SVC_B".to_string()],
        }),
    );
    cfg.security_mut().service_object_groups.insert(
        "SVC_B".to_string(),
        Arc::new(ServiceObjectGroup {
            name: "SVC_B".to_string(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Udp,
                dst_ports: vec![PortRange::single(53)],
                ..ServiceObjectEntry::default()
            }],
            nested_groups: vec!["SVC_A".to_string()],
        }),
    );

    let acl = IpAccessList {
        name: "CYCLIC_OG_ACL".to_string(),
        lines: vec![
            AclLine {
                name: Some("empty-cycle-never-matches".to_string()),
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
                src_object_group: Some("EMPTY_A".to_string()),
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
            AclLine {
                name: Some("cyclic-permit".to_string()),
                sequence: Some(20),
                action: AclAction::Permit,
                protocol: IpProtocol::Any,
                src_prefix: None,
                dst_prefix: Some(v4("203.0.113.0/24")),
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: Some("NET_A".to_string()),
                dst_object_group: None,
                service_object_group: Some("SVC_A".to_string()),
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            },
        ],
    };
    (cfg, acl)
}

#[test]
fn cyclic_object_group_guard_fdd_bdd_and_concrete_agree() {
    let (cfg, acl) = build_cyclic_object_group_config();

    let mut fdd_arena = FddArena::new();
    let fdd_compiled = fdd_arena.compile_ipv4_acl_with_config(&cfg, &acl);
    assert!(fdd_compiled.effective_lines[0].is_false());

    let mut bdd_arena = BddArena::new();
    let bdd_compiled =
        compile_acl_to_bdds_with_config(&mut bdd_arena, &cfg, &acl).expect("compile bdd");
    assert!(bdd_compiled.effective_line_bdds[0].is_false());

    let flows = [
        tcp_flow(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(203, 0, 113, 5),
            44444,
            443,
        ),
        udp_flow(
            Ipv4Addr::new(198, 51, 100, 20),
            Ipv4Addr::new(203, 0, 113, 5),
            53,
        ),
        tcp_flow(
            Ipv4Addr::new(198, 51, 100, 20),
            Ipv4Addr::new(203, 0, 113, 5),
            44444,
            22,
        ),
    ];

    for flow in flows {
        let concrete = test_filter_with_config(&cfg, &acl, flow);
        let expected_permit = concrete.action == AclAction::Permit;
        assert_eq!(fdd_arena.eval(fdd_compiled.permit, flow), expected_permit);
        assert_eq!(
            HeaderSpace::eval_flow(&bdd_arena, bdd_compiled.permit_bdd, flow),
            expected_permit
        );
    }
}

#[test]
fn soa_ipv4_acl_matcher_agrees_with_test_filter_across_chunks() {
    let mut lines = Vec::new();
    for i in 0u8..19 {
        lines.push(AclLine {
            name: Some(format!("term-{i}")),
            sequence: Some(u32::from(i) * 10 + 10),
            action: if i % 2 == 0 {
                AclAction::Permit
            } else {
                AclAction::Deny
            },
            protocol: IpProtocol::Tcp,
            src_prefix: Some(Ipv4Prefix::new(Ipv4Addr::new(10, 1, i, 0), 24).expect("v4")),
            dst_prefix: Some(Ipv4Prefix::new(Ipv4Addr::new(10, 2, i, 0), 24).expect("v4")),
            src_ports: vec![PortRange::new(1024, 65535).expect("range")],
            dst_ports: vec![PortRange::single(8000 + u16::from(i))],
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
        });
    }
    let acl = IpAccessList {
        name: "SOA_TEST".to_string(),
        lines,
    };
    let canonical = CanonicalIpv4Acl::from_ip_access_list(&acl);
    let matcher = canonical.to_soa_matcher();
    assert!(matcher.is_pure_five_tuple());
    assert_eq!(matcher.len(), 19);

    for i in 0u8..21 {
        let flow = tcp_flow(
            Ipv4Addr::new(10, 1, i, 42),
            Ipv4Addr::new(10, 2, i, 99),
            50000,
            8000 + u16::from(i),
        );
        let direct = hier_config_dataplane::test_filter(&acl, flow);
        let soa = hier_config_dataplane::test_soa_filter(&matcher, flow);
        assert_eq!(soa, direct, "mismatch for probe {i}");
    }
}
