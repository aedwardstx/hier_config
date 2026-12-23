//! Phase 8 tests: self-contained `CanonicalAcl` packing & lossless round-trip,
//! fleet-scale `AclStore` / `NetworkSnapshot` deduplication (250M deployed lines),
//! and linear non-expanding 3D object-group FDD & BDD compilation.

use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Instant;

use hier_config_dataplane::{
    Dataplane, FactoredReachabilityEngine, FlowDisposition, StartLocation,
    SymbolicReachabilityEngine,
};
use hier_config_ir::{
    AclAction, AclStore, CanonicalIpv4Acl, CanonicalIpv6Acl, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix, Ipv6AccessList, Ipv6Prefix, NetworkObjectGroup, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, PackedIpv4AclLine, PackedIpv6AclLine, PortRange, ServiceObjectEntry,
    ServiceObjectGroup, StaticRoute, StaticRouteNextHop, TcpFlags,
};
use hier_config_symbolic::{
    BddArena, FddArena, FddField, FddId, HeaderSpace, compile_acl_to_bdds_with_config,
    compile_acl_to_bdds_with_config_and_resolutions,
    compile_ipv6_acl_to_bdds_with_config_and_resolutions,
    compile_ipv6_acl_to_bdds_with_config_for_interface, test_filter_with_config,
};
use hier_config_topology::{NetworkSnapshot, RuntimeResolutions};

use crate::common::{
    empty_acl_line, empty_ipv6_acl_line, tcp_flow_v4 as tcp_flow, udp_flow_v4, v4_pfx as v4, v4a,
    v6_pfx as v6,
};

const _: () = assert!(size_of::<PackedIpv4AclLine>() <= 32);
const _: () = assert!(size_of::<PackedIpv6AclLine>() <= 56);

const fn udp_flow(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> hier_config_symbolic::Flow {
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
    let _mem_guard = crate::common::SCALE_MEMORY_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dst_pfx = v4("198.51.100.0/24");
    let build_template = |t: usize| -> IpAccessList {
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
            line.src_prefix =
                Some(Ipv4Prefix::new(Ipv4Addr::new(10, t_octet, hi, lo), 32).expect("v4"));
            line.dst_prefix = Some(dst_pfx);
            line.dst_ports = vec![PortRange::single(port)];
            lines.push(line);
        }
        IpAccessList {
            name: format!("CORP_TEMPLATE_{t:03}"),
            lines,
        }
    };

    // Stream-intern each template into `store` first, verify its memory bound, and drop it
    // before interning into `snapshot` so the two 16 MiB stores never overlap in RAM.
    let mut store = AclStore::new();
    let mut expected_hashes: Vec<u128> = Vec::with_capacity(NUM_TEMPLATES);
    for t in 0..NUM_TEMPLATES {
        let tpl = build_template(t);
        let canonical = store.intern_ipv4(&tpl);
        expected_hashes.push(canonical.content_hash);
    }
    assert_eq!(store.unique_count(), NUM_TEMPLATES);
    assert!(store.total_interned_bytes() < MAX_INTERNED_BYTES);
    drop(store);

    let mut snapshot = NetworkSnapshot::new();
    let mut canonical_templates: Vec<Arc<CanonicalIpv4Acl>> = Vec::with_capacity(NUM_TEMPLATES);
    let mut template_0: Option<IpAccessList> = None;

    for (t, &expected_hash) in expected_hashes.iter().enumerate() {
        let tpl = build_template(t);
        let arc1 = snapshot.intern_ipv4_acl(format!("edge-{t:05}"), &tpl);
        assert_eq!(arc1.content_hash, expected_hash);
        let second_idx = t + NUM_TEMPLATES;
        let arc2 = snapshot.intern_ipv4_acl(format!("edge-{second_idx:05}"), &tpl);
        assert_eq!(arc2.content_hash, expected_hash);
        canonical_templates.push(arc1);
        if t == 0 {
            template_0 = Some(tpl);
        }
    }

    for binding_idx in (NUM_TEMPLATES * 2)..TOTAL_BINDINGS {
        let tpl_idx = binding_idx % NUM_TEMPLATES;
        let device_name = format!("edge-{binding_idx:05}");
        let arc = snapshot.intern_canonical_ipv4_acl(device_name, &canonical_templates[tpl_idx]);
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

    let tpl0 = template_0.expect("template 0");
    let mk_dev = || {
        let mut d = NeutralConfig::new();
        d.security_mut()
            .ipv4_acls
            .insert(tpl0.name.clone(), tpl0.clone());
        NeutralDeviceConfig::from_model(d)
    };
    let mut dev_snap = NetworkSnapshot::new()
        .with_device("r1", mk_dev())
        .with_device("r2", mk_dev());
    let dev_stats = dev_snap.intern_device_acls();
    assert_eq!((dev_stats.unique_acls, dev_stats.total_bindings), (1, 2));
    assert!(Arc::ptr_eq(
        dev_snap
            .interned_ipv4_acl("r1", &tpl0.name)
            .expect("r1 acl"),
        dev_snap
            .interned_ipv4_acl("r2", &tpl0.name)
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
            group.push_prefix(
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
        tcp_flow(v4a(10, 10, 1, 200), v4a(10, 20, 2, 100), 54321, 8025),
        udp_flow(v4a(10, 10, 3, 231), v4a(10, 20, 3, 231), 9049),
        tcp_flow(v4a(10, 10, 0, 5), v4a(10, 20, 0, 5), 40000, 8005),
        tcp_flow(v4a(10, 10, 3, 232), v4a(10, 20, 0, 1), 40000, 8000),
        tcp_flow(v4a(10, 10, 0, 1), v4a(10, 20, 3, 232), 40000, 8000),
        tcp_flow(v4a(10, 10, 0, 1), v4a(10, 20, 0, 1), 40000, 8050),
        udp_flow(v4a(10, 10, 0, 1), v4a(10, 20, 0, 1), 8000),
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
            Arc::new(
                NetworkObjectGroup::new(name.to_string())
                    .with_prefixes(pfx.map(v4))
                    .with_nested_groups(vec![nested.to_string()]),
            ),
        );
    }
    for (name, protocol, port, nested) in [
        ("SVC_A", IpProtocol::Tcp, 443, "SVC_B"),
        ("SVC_B", IpProtocol::Udp, 53, "SVC_A"),
    ] {
        cfg.security_mut().service_object_groups.insert(
            name.to_string(),
            Arc::new(ServiceObjectGroup {
                name: name.to_string().into(),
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
        tcp_flow(v4a(192, 0, 2, 10), v4a(203, 0, 113, 5), 44444, 443),
        udp_flow(v4a(198, 51, 100, 20), v4a(203, 0, 113, 5), 53),
        tcp_flow(v4a(198, 51, 100, 20), v4a(203, 0, 113, 5), 44444, 22),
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
            hier_config_symbolic::test_soa_filter(&matcher, flow),
            hier_config_symbolic::test_filter(&acl, flow),
            "mismatch for probe {i}"
        );
    }
}

fn build_200x200x20_dual_stack_fqdn_og_fixture() -> (
    NeutralConfig,
    RuntimeResolutions,
    IpAccessList,
    Ipv6AccessList,
) {
    let mut cfg = NeutralConfig::new();
    let mut resolutions = RuntimeResolutions::new();
    resolutions.insert_fqdn(
        "api.example.internal",
        vec![
            IpPrefix::V4(v4("198.51.100.77/32")),
            IpPrefix::V6(v6("2001:db8:f00d::77/128")),
        ],
    );

    // Nested 200-entry SRC and DST groups (100 direct + 100 nested + FQDN on DST).
    for (root_name, child_name, v4_second, v6_seg, add_fqdn) in [
        ("SRC_200", "SRC_NESTED_100", 30u8, 0x1000u16, false),
        ("DST_200", "DST_NESTED_100", 40u8, 0x2000u16, true),
    ] {
        let mut child = NetworkObjectGroup::new(child_name);
        for i in 100u16..200 {
            let lo = u8::try_from(i & 0xFF).expect("u8");
            child
                .push_prefix(Ipv4Prefix::new(Ipv4Addr::new(10, v4_second, 1, lo), 32).expect("v4"));
            child.extra_mut().ipv6_prefixes.push(
                Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, v6_seg, 1, 0, 0, 0, i), 128)
                    .expect("v6"),
            );
        }
        if add_fqdn {
            child
                .extra_mut()
                .fqdns
                .push("api.example.internal".to_string().into());
        }
        cfg.security_mut()
            .network_object_groups
            .insert(child_name.to_string(), Arc::new(child));

        let mut root = NetworkObjectGroup::new(root_name);
        for i in 0u16..100 {
            let lo = u8::try_from(i & 0xFF).expect("u8");
            root.push_prefix(Ipv4Prefix::new(Ipv4Addr::new(10, v4_second, 0, lo), 32).expect("v4"));
            root.extra_mut().ipv6_prefixes.push(
                Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, v6_seg, 0, 0, 0, 0, i), 128)
                    .expect("v6"),
            );
        }
        root.extra_mut()
            .nested_groups
            .push(child_name.to_string().into());
        cfg.security_mut()
            .network_object_groups
            .insert(root_name.to_string(), Arc::new(root));
    }

    let mut svc = ServiceObjectGroup::new("SVC_20");
    for p in 0u16..10 {
        svc.entries.push(ServiceObjectEntry {
            protocol: IpProtocol::Tcp,
            dst_ports: vec![PortRange::single(8100 + p)],
            ..ServiceObjectEntry::default()
        });
        svc.entries.push(ServiceObjectEntry {
            protocol: IpProtocol::Udp,
            dst_ports: vec![PortRange::single(9100 + p)],
            ..ServiceObjectEntry::default()
        });
    }
    cfg.security_mut()
        .service_object_groups
        .insert("SVC_20".to_string(), Arc::new(svc));

    // IPv4 ACL: deny canary, permit 200x200x20 matrix.
    let mut deny_v4 = empty_acl_line(AclAction::Deny);
    deny_v4.name = Some("deny-canary-v4".to_string());
    deny_v4.protocol = IpProtocol::Tcp;
    deny_v4.src_prefix = Some(v4("10.30.0.5/32"));
    deny_v4.dst_prefix = Some(v4("10.40.0.5/32"));
    deny_v4.dst_ports = vec![PortRange::single(8105)];

    let mut permit_v4 = empty_acl_line(AclAction::Permit);
    permit_v4.name = Some("permit-matrix-v4".to_string());
    permit_v4.src_object_group = Some("SRC_200".to_string());
    permit_v4.dst_object_group = Some("DST_200".to_string());
    permit_v4.service_object_group = Some("SVC_20".to_string());

    let acl_v4 = IpAccessList {
        name: "MATRIX_V4".to_string(),
        lines: vec![deny_v4, permit_v4],
    };

    // IPv6 ACL: deny canary, permit 200x200x20 matrix.
    let mut deny_v6 = empty_ipv6_acl_line(AclAction::Deny);
    deny_v6.name = Some("deny-canary-v6".to_string());
    deny_v6.protocol = IpProtocol::Tcp;
    deny_v6.src_prefix = Some(v6("2001:db8:1000::5/128"));
    deny_v6.dst_prefix = Some(v6("2001:db8:2000::5/128"));
    deny_v6.dst_ports = vec![PortRange::single(8105)];

    let mut permit_v6 = empty_ipv6_acl_line(AclAction::Permit);
    permit_v6.name = Some("permit-matrix-v6".to_string());
    permit_v6.src_object_group = Some("SRC_200".to_string());
    permit_v6.dst_object_group = Some("DST_200".to_string());
    permit_v6.service_object_group = Some("SVC_20".to_string());

    let acl_v6 = Ipv6AccessList {
        name: "MATRIX_V6".to_string(),
        lines: vec![deny_v6, permit_v6],
    };

    (cfg, resolutions, acl_v4, acl_v6)
}

#[test]
fn non_expanding_200x200x20_ipv4_and_ipv6_nested_fqdn_object_groups_fdd_and_bdd() {
    let (cfg, resolutions, acl_v4, acl_v6) = build_200x200x20_dual_stack_fqdn_og_fixture();

    // 1. Direct encode_ipv6_prefix_set interval merge sanity check.
    let mut fdd_arena = FddArena::new();
    let v6_set = fdd_arena.encode_ipv6_prefix_set(
        FddField::DstIp,
        &[v6("2001:db8:2000::/48"), v6("2001:db8:2001::/48")],
    );
    assert!(fdd_arena.eval(
        v6_set,
        hier_config_symbolic::Flow {
            src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1000, 0, 0, 0, 0, 1)),
            dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x2001, 0, 0, 0, 0, 42)),
            ip_protocol: 6,
            src_port: 50000,
            dst_port: 443,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: hier_config_symbolic::TcpFlags::from_bits(0),
        },
    ));

    // 2. Full + restricted FDD compilation for IPv4 and IPv6 with FQDN resolutions.
    let t0 = Instant::now();
    let fdd_v4 =
        fdd_arena.compile_ipv4_acl_with_config_and_resolutions(&cfg, &acl_v4, Some(&resolutions));
    let fdd_v6 =
        fdd_arena.compile_ipv6_acl_with_config_and_resolutions(&cfg, &acl_v6, Some(&resolutions));
    let fdd_v4_restr = fdd_arena.compile_ipv4_acl_restricted_with_config(
        &cfg,
        &acl_v4,
        FddId::TRUE,
        Some(&resolutions),
    );
    let fdd_v6_restr = fdd_arena.compile_ipv6_acl_restricted_with_config(
        &cfg,
        &acl_v6,
        FddId::TRUE,
        Some(&resolutions),
    );
    let fdd_elapsed = t0.elapsed();
    assert!(
        fdd_elapsed.as_millis() < 500,
        "200x200x20 FDD compile took {fdd_elapsed:?}"
    );
    assert_eq!(fdd_v4.permit, fdd_v4_restr);
    assert_eq!(fdd_v6.permit, fdd_v6_restr);

    // 3. Full BDD compilation for IPv4 and IPv6 with FQDN resolutions + interface wrapper.
    let t1 = Instant::now();
    let mut bdd_arena = BddArena::new();
    let bdd_v4 = compile_acl_to_bdds_with_config_and_resolutions(
        &mut bdd_arena,
        &cfg,
        &acl_v4,
        Some(&resolutions),
    )
    .expect("compile v4 bdd");
    let bdd_v6 = compile_ipv6_acl_to_bdds_with_config_and_resolutions(
        &mut bdd_arena,
        &cfg,
        &acl_v6,
        Some(&resolutions),
    )
    .expect("compile v6 bdd");
    let bdd_v6_iface = compile_ipv6_acl_to_bdds_with_config_for_interface(
        &mut bdd_arena,
        Some(&cfg),
        &acl_v6,
        "eth0",
        None,
    )
    .expect("compile v6 iface bdd");
    let bdd_elapsed = t1.elapsed();
    assert!(
        bdd_elapsed.as_millis() < 1500,
        "200x200x20 BDD compile took {bdd_elapsed:?}"
    );

    // Probe IPv4: nested, FQDN-hydrated, canary-denied, and negative.
    let v4_probes = [
        (
            tcp_flow(v4a(10, 30, 1, 150), v4a(10, 40, 1, 150), 40000, 8102),
            true,
        ),
        (
            tcp_flow(v4a(10, 30, 0, 10), v4a(198, 51, 100, 77), 40000, 8109),
            true,
        ),
        (
            tcp_flow(v4a(10, 30, 0, 5), v4a(10, 40, 0, 5), 40000, 8105),
            false,
        ),
        (udp_flow(v4a(10, 30, 0, 1), v4a(10, 40, 0, 1), 9104), true),
        (
            tcp_flow(v4a(10, 30, 0, 1), v4a(10, 40, 0, 1), 40000, 8199),
            false,
        ),
    ];
    for (flow, expected) in v4_probes {
        assert_eq!(fdd_arena.eval(fdd_v4.permit, flow), expected);
        assert_eq!(
            HeaderSpace::eval_flow(&bdd_arena, bdd_v4.permit_bdd, flow),
            expected
        );
    }

    // Probe IPv6: nested, FQDN-hydrated, canary-denied, and negative.
    let mk_v6_flow =
        |src: Ipv6Addr, dst: Ipv6Addr, proto: u8, dst_port: u16| hier_config_symbolic::Flow {
            src_ip: IpAddr::V6(src),
            dst_ip: IpAddr::V6(dst),
            ip_protocol: proto,
            src_port: 40000,
            dst_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: hier_config_symbolic::TcpFlags::from_bits(0),
        };
    let v6_probes = [
        (
            mk_v6_flow(
                Ipv6Addr::new(0x2001, 0xdb8, 0x1000, 1, 0, 0, 0, 150),
                Ipv6Addr::new(0x2001, 0xdb8, 0x2000, 1, 0, 0, 0, 150),
                6,
                8102,
            ),
            true,
            true,
        ),
        (
            mk_v6_flow(
                Ipv6Addr::new(0x2001, 0xdb8, 0x1000, 0, 0, 0, 0, 10),
                Ipv6Addr::new(0x2001, 0xdb8, 0xf00d, 0, 0, 0, 0, 0x77),
                6,
                8109,
            ),
            true,
            false, // interface helper without resolutions does not hydrate FQDN
        ),
        (
            mk_v6_flow(
                Ipv6Addr::new(0x2001, 0xdb8, 0x1000, 0, 0, 0, 0, 5),
                Ipv6Addr::new(0x2001, 0xdb8, 0x2000, 0, 0, 0, 0, 5),
                6,
                8105,
            ),
            false,
            false,
        ),
        (
            mk_v6_flow(
                Ipv6Addr::new(0x2001, 0xdb8, 0x1000, 0, 0, 0, 0, 1),
                Ipv6Addr::new(0x2001, 0xdb8, 0x2000, 0, 0, 0, 0, 1),
                17,
                9104,
            ),
            true,
            true,
        ),
    ];
    for (flow, expected, expected_no_res) in v6_probes {
        assert_eq!(fdd_arena.eval(fdd_v6.permit, flow), expected);
        assert_eq!(
            HeaderSpace::eval_flow(&bdd_arena, bdd_v6.permit_bdd, flow),
            expected
        );
        assert_eq!(
            HeaderSpace::eval_flow(&bdd_arena, bdd_v6_iface.permit_bdd, flow),
            expected_no_res
        );
    }

    // 4. End-to-end SymbolicReachabilityEngine (Layer 1) & FactoredReachabilityEngine (Layer 2)
    //    both handle 200x200x20 object-group ACLs + FQDN resolutions without Cartesian expansion.
    let mut r1 = cfg;
    r1.security_mut()
        .ipv4_acls
        .insert(acl_v4.name.clone(), acl_v4.clone());
    r1.security_mut()
        .ipv6_acls
        .insert(acl_v6.name.clone(), acl_v6.clone());
    let mut eth0 = NeutralInterface::new("eth0");
    eth0.l3_mut().ipv4_addresses.push(v4("10.30.0.1/16"));
    eth0.l3_mut().ipv6_addresses.push(v6("2001:db8:1000::1/48"));
    eth0.security_mut().ingress_ipv4_acl = Some(acl_v4.name.clone());
    eth0.security_mut().ingress_ipv6_acl = Some(acl_v6.name.clone());
    r1.interfaces.insert("eth0".to_string(), eth0);

    let mut lo0 = NeutralInterface::new("lo0");
    lo0.l3_mut().ipv4_addresses.push(v4("198.51.100.77/32"));
    lo0.l3_mut()
        .ipv6_addresses
        .push(v6("2001:db8:f00d::77/128"));
    r1.interfaces.insert("lo0".to_string(), lo0);
    r1.routing_mut().static_routes.push(StaticRoute::new(
        IpPrefix::V4(v4("10.40.0.0/16")),
        StaticRouteNextHop::Interface {
            interface: "eth0".to_string(),
        },
    ));

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_fqdn_resolution(
            "api.example.internal",
            vec![
                IpPrefix::V4(v4("198.51.100.77/32")),
                IpPrefix::V6(v6("2001:db8:f00d::77/128")),
            ],
        );
    let dp = Dataplane::from_snapshot(&snap);
    let start = StartLocation::interface("r1", "eth0");

    // Layer 1 (restricted + full)
    let mut sym_arena = BddArena::new();
    let v4_fqdn_query = HeaderSpace::encode_dst_ipv4_prefix(
        &mut sym_arena,
        hier_config_symbolic::Ipv4Prefix::new(v4a(198, 51, 100, 77), 32).expect("v4"),
    )
    .expect("dst");
    let v4_only = HeaderSpace::encode_ipv4_only(&mut sym_arena).expect("v4");
    let q_v4 = sym_arena.and(v4_only, v4_fqdn_query).expect("and");
    let sym_v4 = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut sym_arena, &start, q_v4)
        .expect("sym v4");
    assert!(
        sym_v4
            .dispositions()
            .contains_key(&FlowDisposition::Accepted),
        "Layer 1 should permit FQDN-hydrated IPv4 flow"
    );

    // Layer 2 (FactoredReachabilityEngine)
    let mut fdd_q = FddArena::new();
    let fdd_fqdn_dst = fdd_q.encode_ipv4_prefix(FddField::DstIp, v4("198.51.100.77/32"));
    let fdd_v4_only = fdd_q.encode_ipv4_only();
    let fdd_query = fdd_q.and(fdd_v4_only, fdd_fqdn_dst);
    let factored_v4 = FactoredReachabilityEngine::new(&dp).reachability(&start, fdd_q, fdd_query);
    assert!(
        factored_v4
            .witnesses
            .contains_key(&FlowDisposition::Accepted),
        "Layer 2 should permit FQDN-hydrated IPv4 flow without Cartesian expansion"
    );
}
