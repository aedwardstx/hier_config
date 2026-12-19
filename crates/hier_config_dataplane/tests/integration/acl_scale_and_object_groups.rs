//! Phase 8 tests: self-contained `CanonicalAcl` packing & lossless round-trip,
//! fleet-scale `AclStore` / `NetworkSnapshot` deduplication (250M deployed lines),
//! and linear non-expanding 3D object-group FDD & BDD compilation.

use std::mem::size_of;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use hier_config_dataplane::{
    BddArena, FddArena, HeaderSpace, compile_acl_to_bdds_with_config, test_filter_with_config,
};
use hier_config_ir::{
    AclAction, AclStore, CanonicalIpv4Acl, CanonicalIpv6Acl, IpAccessList, IpProtocol, Ipv4Prefix,
    Ipv6AccessList, NetworkObjectGroup, NeutralConfig, NeutralDeviceConfig, PackedIpv4AclLine,
    PackedIpv6AclLine, PortRange, ServiceObjectEntry, ServiceObjectGroup, TcpFlags,
};
use hier_config_topology::NetworkSnapshot;

use crate::common::{
    empty_acl_line, empty_ipv6_acl_line, tcp_flow_v4 as tcp_flow, udp_flow_v4, v4_pfx as v4,
    v6_pfx as v6,
};

const _: () = assert!(size_of::<PackedIpv4AclLine>() <= 32);
const _: () = assert!(size_of::<PackedIpv6AclLine>() <= 56);

const fn udp_flow(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> hier_config_dataplane::Flow {
    udp_flow_v4(src, dst, 50000, dst_port)
}

fn sample_ipv4_acl() -> IpAccessList {
    let mut l0 = empty_acl_line(AclAction::Permit);
    l0.name = Some("allow-corp-https".to_string());
    l0.sequence = Some(10);
    l0.protocol = IpProtocol::Tcp;
    l0.src_prefix = Some(v4("192.0.2.1/24"));
    l0.dst_prefix = Some(v4("198.51.100.10/32"));
    l0.src_ports = vec![
        PortRange::new(1024, 65535).expect("range"),
        PortRange::single(443),
    ];
    l0.dst_ports = vec![
        PortRange::single(443),
        PortRange::new(8443, 8444).expect("range"),
    ];
    l0.tcp_flags = Some(TcpFlags::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN));
    l0.log = true;
    l0.src_object_group = Some("CORP_NETS".to_string());
    l0.dst_object_group = Some("WEB_VIP_NETS".to_string());
    l0.service_object_group = Some("WEB_SERVICES".to_string());

    let mut l1 = empty_acl_line(AclAction::Permit);
    l1.name = Some("allow-ping".to_string());
    l1.sequence = Some(20);
    l1.protocol = IpProtocol::Icmp;
    l1.dst_prefix = Some(v4("203.0.113.0/24"));
    l1.icmp_type = Some(8);
    l1.icmp_code = Some(0);

    let mut l2 = empty_acl_line(AclAction::Deny);
    l2.sequence = Some(30);
    l2.log = true;

    IpAccessList {
        name: "EDGE_INBOUND_V4".to_string(),
        lines: vec![l0, l1, l2],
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

    let mut v6_0 = empty_ipv6_acl_line(AclAction::Permit);
    v6_0.name = Some("junos-term-v6-https".to_string());
    v6_0.sequence = Some(100);
    v6_0.protocol = IpProtocol::Tcp;
    v6_0.src_prefix = Some(v6("2001:db8:1::1/48"));
    v6_0.dst_prefix = Some(v6("2001:db8:2::10/128"));
    v6_0.src_ports = vec![PortRange::new(1024, 65535).expect("range")];
    v6_0.dst_ports = vec![PortRange::single(443), PortRange::single(8443)];
    v6_0.tcp_flags = Some(TcpFlags::require_all(TcpFlags::ACK));
    v6_0.log = true;

    let mut v6_1 = empty_ipv6_acl_line(AclAction::Permit);
    v6_1.name = Some("junos-term-v6-nd".to_string());
    v6_1.sequence = Some(200);
    v6_1.protocol = IpProtocol::Icmpv6;
    v6_1.icmp_type = Some(135);
    v6_1.icmp_code = Some(0);

    let ipv6_acl = Ipv6AccessList {
        name: "EDGE_INBOUND_V6".to_string(),
        lines: vec![v6_0, v6_1],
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
        #[allow(clippy::needless_collect)]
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
                                let mut line = empty_acl_line(if i % 10 == 9 {
                                    AclAction::Deny
                                } else {
                                    AclAction::Permit
                                });
                                line.sequence = Some(seq);
                                line.protocol = IpProtocol::Tcp;
                                line.src_prefix = Some(
                                    Ipv4Prefix::new(Ipv4Addr::new(10, t_octet, hi, lo), 32)
                                        .expect("v4"),
                                );
                                line.dst_prefix = Some(dst_pfx);
                                line.dst_ports = vec![PortRange::single(port)];
                                lines.push(line);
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
            .flat_map(|h| h.join().expect("worker"))
            .collect()
    });

    let mut store = AclStore::new();
    let canonical_templates: Vec<Arc<CanonicalIpv4Acl>> =
        templates.iter().map(|tpl| store.intern_ipv4(tpl)).collect();

    assert_eq!(store.unique_count(), NUM_TEMPLATES);
    assert!(store.total_interned_bytes() < MAX_INTERNED_BYTES);

    let mut snapshot = NetworkSnapshot::new();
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
    assert!(stats.interned_bytes < MAX_INTERNED_BYTES);

    let mk_dev = || {
        let mut d = NeutralConfig::new();
        d.security_mut()
            .ipv4_acls
            .insert(templates[0].name.clone(), templates[0].clone());
        NeutralDeviceConfig::from_model(d)
    };
    let mut dev_snap = NetworkSnapshot::new()
        .with_device("r1", mk_dev())
        .with_device("r2", mk_dev());
    let dev_stats = dev_snap.intern_device_acls();
    assert_eq!((dev_stats.unique_acls, dev_stats.total_bindings), (1, 2));
    assert!(Arc::ptr_eq(
        dev_snap
            .interned_ipv4_acl("r1", &templates[0].name)
            .expect("r1 acl"),
        dev_snap
            .interned_ipv4_acl("r2", &templates[0].name)
            .expect("r2 acl"),
    ));
}

fn build_3d_object_group_config() -> (NeutralConfig, IpAccessList) {
    let mut cfg = NeutralConfig::new();
    for (name, second_octet) in [("SRC_1000", 10u8), ("DST_1000", 20u8)] {
        let mut group = NetworkObjectGroup::new(name);
        for i in 0u32..1_000 {
            let third = u8::try_from((i >> 8) & 0xFF).expect("u8");
            let fourth = u8::try_from(i & 0xFF).expect("u8");
            group.prefixes.push(
                Ipv4Prefix::new(Ipv4Addr::new(10, second_octet, third, fourth), 32).expect("v4"),
            );
        }
        cfg.security_mut()
            .network_object_groups
            .insert(name.to_string(), Arc::new(group));
    }

    let mut service_group = ServiceObjectGroup::new("SVC_100");
    for (protocol, base) in [(IpProtocol::Tcp, 8000u16), (IpProtocol::Udp, 9000u16)] {
        for p in 0u16..50 {
            service_group.entries.push(ServiceObjectEntry {
                protocol,
                dst_ports: vec![PortRange::single(base + p)],
                ..ServiceObjectEntry::default()
            });
        }
    }
    cfg.security_mut()
        .service_object_groups
        .insert("SVC_100".to_string(), Arc::new(service_group));

    let mut deny_canary = empty_acl_line(AclAction::Deny);
    deny_canary.name = Some("deny-canary".to_string());
    deny_canary.sequence = Some(10);
    deny_canary.protocol = IpProtocol::Tcp;
    deny_canary.src_prefix = Some(v4("10.10.0.5/32"));
    deny_canary.dst_prefix = Some(v4("10.20.0.5/32"));
    deny_canary.dst_ports = vec![PortRange::single(8005)];

    let mut permit_3d = empty_acl_line(AclAction::Permit);
    permit_3d.name = Some("permit-3d-matrix".to_string());
    permit_3d.sequence = Some(20);
    permit_3d.src_object_group = Some("SRC_1000".to_string());
    permit_3d.dst_object_group = Some("DST_1000".to_string());
    permit_3d.service_object_group = Some("SVC_100".to_string());

    (
        cfg,
        IpAccessList {
            name: "HUGE_3D_OG".to_string(),
            lines: vec![deny_canary, permit_3d],
        },
    )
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
        "3D object-group compilation took {elapsed:?}"
    );

    let probe_flows = [
        tcp_flow(
            Ipv4Addr::new(10, 10, 1, 200),
            Ipv4Addr::new(10, 20, 2, 100),
            54321,
            8025,
        ),
        udp_flow(
            Ipv4Addr::new(10, 10, 3, 231),
            Ipv4Addr::new(10, 20, 3, 231),
            9049,
        ),
        tcp_flow(
            Ipv4Addr::new(10, 10, 0, 5),
            Ipv4Addr::new(10, 20, 0, 5),
            40000,
            8005,
        ),
        tcp_flow(
            Ipv4Addr::new(10, 10, 3, 232),
            Ipv4Addr::new(10, 20, 0, 1),
            40000,
            8000,
        ),
        tcp_flow(
            Ipv4Addr::new(10, 10, 0, 1),
            Ipv4Addr::new(10, 20, 3, 232),
            40000,
            8000,
        ),
        tcp_flow(
            Ipv4Addr::new(10, 10, 0, 1),
            Ipv4Addr::new(10, 20, 0, 1),
            40000,
            8050,
        ),
        udp_flow(
            Ipv4Addr::new(10, 10, 0, 1),
            Ipv4Addr::new(10, 20, 0, 1),
            8000,
        ),
    ];

    for flow in probe_flows {
        let concrete = test_filter_with_config(&cfg, &acl, flow);
        let fdd_permit = fdd_arena.eval(compiled.permit, flow);
        assert_ne!(fdd_permit, fdd_arena.eval(compiled.deny, flow));
        assert_eq!(fdd_permit, concrete.action == AclAction::Permit);
    }
}

fn build_cyclic_object_group_config() -> (NeutralConfig, IpAccessList) {
    let mut cfg = NeutralConfig::new();
    for (name, pfx, nested) in [
        ("NET_A", Some("192.0.2.0/24"), "NET_B"),
        ("NET_B", Some("198.51.100.0/24"), "NET_A"),
        ("EMPTY_A", None, "EMPTY_B"),
        ("EMPTY_B", None, "EMPTY_A"),
    ] {
        cfg.security_mut().network_object_groups.insert(
            name.to_string(),
            Arc::new(NetworkObjectGroup {
                name: name.to_string(),
                prefixes: pfx.map(v4).into_iter().collect(),
                ipv6_prefixes: Vec::new(),
                fqdns: Vec::new(),
                nested_groups: vec![nested.to_string()],
            }),
        );
    }
    for (name, protocol, port, nested) in [
        ("SVC_A", IpProtocol::Tcp, 443, "SVC_B"),
        ("SVC_B", IpProtocol::Udp, 53, "SVC_A"),
    ] {
        cfg.security_mut().service_object_groups.insert(
            name.to_string(),
            Arc::new(ServiceObjectGroup {
                name: name.to_string(),
                entries: vec![ServiceObjectEntry {
                    protocol,
                    dst_ports: vec![PortRange::single(port)],
                    ..ServiceObjectEntry::default()
                }],
                nested_groups: vec![nested.to_string()],
            }),
        );
    }

    let mut l0 = empty_acl_line(AclAction::Deny);
    l0.name = Some("empty-cycle-never-matches".to_string());
    l0.sequence = Some(10);
    l0.src_object_group = Some("EMPTY_A".to_string());

    let mut l1 = empty_acl_line(AclAction::Permit);
    l1.name = Some("cyclic-permit".to_string());
    l1.sequence = Some(20);
    l1.dst_prefix = Some(v4("203.0.113.0/24"));
    l1.src_object_group = Some("NET_A".to_string());
    l1.service_object_group = Some("SVC_A".to_string());

    (
        cfg,
        IpAccessList {
            name: "CYCLIC_OG_ACL".to_string(),
            lines: vec![l0, l1],
        },
    )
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
        let expected_permit = test_filter_with_config(&cfg, &acl, flow).action == AclAction::Permit;
        assert_eq!(fdd_arena.eval(fdd_compiled.permit, flow), expected_permit);
        assert_eq!(
            HeaderSpace::eval_flow(&bdd_arena, bdd_compiled.permit_bdd, flow),
            expected_permit
        );
    }
}

#[test]
fn soa_ipv4_acl_matcher_agrees_with_test_filter_across_chunks() {
    let lines = (0u8..19)
        .map(|i| {
            let mut l = empty_acl_line(if i % 2 == 0 {
                AclAction::Permit
            } else {
                AclAction::Deny
            });
            l.name = Some(format!("term-{i}"));
            l.sequence = Some(u32::from(i) * 10 + 10);
            l.protocol = IpProtocol::Tcp;
            l.src_prefix = Some(Ipv4Prefix::new(Ipv4Addr::new(10, 1, i, 0), 24).expect("v4"));
            l.dst_prefix = Some(Ipv4Prefix::new(Ipv4Addr::new(10, 2, i, 0), 24).expect("v4"));
            l.src_ports = vec![PortRange::new(1024, 65535).expect("range")];
            l.dst_ports = vec![PortRange::single(8000 + u16::from(i))];
            l
        })
        .collect();
    let acl = IpAccessList {
        name: "SOA_TEST".to_string(),
        lines,
    };
    let matcher = CanonicalIpv4Acl::from_ip_access_list(&acl).to_soa_matcher();
    assert!(matcher.is_pure_five_tuple());
    assert_eq!(matcher.len(), 19);

    for i in 0u8..21 {
        let flow = tcp_flow(
            Ipv4Addr::new(10, 1, i, 42),
            Ipv4Addr::new(10, 2, i, 99),
            50000,
            8000 + u16::from(i),
        );
        assert_eq!(
            hier_config_dataplane::test_soa_filter(&matcher, flow),
            hier_config_dataplane::test_filter(&acl, flow),
            "mismatch for probe {i}"
        );
    }
}
