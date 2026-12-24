use super::routes::{
    AdaptiveIndices, format_ip_prefix_fast, rle_or_constant_column, unpack_next_hop,
};
use super::*;
use crate::test_support::{add_v4_iface, assert_row_cols, ip_pfx, static_route, v4_ip, v4_pfx};
use hier_config_ir::{
    IpProtocol, NetworkObjectGroup, NeutralConfig, NeutralDeviceConfig, PortRange, SecurityZone,
    StaticRouteNextHop, ZonePolicyRule,
};
use std::net::Ipv4Addr;

fn build_expected_routes_table(
    dp: &Dataplane,
    prefix_filter: Option<IrIpPrefix>,
    protocols: &[RouteProtocol],
    limit: Option<usize>,
) -> AnswerTable {
    let arena = dp.route_arena();
    let cols = RoutesQuestion::new().execute(dp).columns().to_vec();
    let mut rows = Vec::new();
    for (node_name, vrf_ribs) in dp.packed_ribs() {
        for (vrf_name, packed_rib) in vrf_ribs {
            let rib = packed_rib.to_vrf_rib(arena);
            for route in rib.routes().values().flat_map(|v| v.iter()) {
                if prefix_filter.is_some_and(|target| route.prefix != target)
                    || (!protocols.is_empty() && !protocols.contains(&route.protocol))
                {
                    continue;
                }
                let (nh_type, nh_ip, nh_iface, next_vrf) = unpack_next_hop(&route.next_hop);
                rows.push(answer_row! {
                    "node" => node_name.clone(), "vrf" => vrf_name.clone(),
                    "network" => format_ip_prefix_fast(route.prefix),
                    "protocol" => route_protocol_name(route.protocol),
                    "admin_distance" => route.admin_distance, "metric" => route.metric,
                    "next_hop_type" => nh_type, "next_hop_ip" => nh_ip,
                    "next_hop_interface" => nh_iface, "next_vrf" => next_vrf,
                    "tag" => route.tag,
                });
            }
        }
    }
    let mut tbl = AnswerTable::new("routes", cols).with_rows(rows);
    if let Some(cap) = limit {
        tbl.truncate_rows(cap);
    }
    tbl
}

#[test]
fn header_constraint_and_error_variants() {
    let mut arena = BddArena::new();
    let bdd = HeaderConstraint::any()
        .with_src_port(HsPortRange::single(12345))
        .with_icmp_type(8)
        .with_icmp_code(0)
        .encode(&mut arena)
        .expect("encode");
    assert!(arena.is_sat(bdd));

    let hdr_err = QuestionError::from(HeaderError::InvalidPortRange { start: 10, end: 5 });
    assert!(hdr_err.to_string().contains("invalid header constraint"));
    assert!(hdr_err.source().is_some());

    let param_err = QuestionError::InvalidParameter("bad arg".to_string());
    assert!(param_err.to_string().contains("bad arg"));
    assert!(param_err.source().is_none());

    let bdd_err = QuestionError::from(BddLimitError {
        limit: 1,
        attempted: 2,
    });
    assert!(bdd_err.source().is_some());
}

#[test]
fn reverse_flow_icmp_variants() {
    let icmp_req = Flow {
        src_ip: v4_ip("10.0.0.1"),
        dst_ip: v4_ip("10.0.0.2"),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let rev = hier_config_forwarding::firewall::build_return_flow(icmp_req);
    assert_eq!(rev.icmp_type, 0);
    assert_eq!(rev.src_ip, icmp_req.dst_ip);

    let icmpv6_req = Flow {
        ip_protocol: 58,
        icmp_type: 128,
        ..icmp_req
    };
    assert_eq!(
        hier_config_forwarding::firewall::build_return_flow(icmpv6_req).icmp_type,
        129
    );
}

#[test]
fn label_helper_mappings() {
    for (disp, expected) in [
        (FlowDisposition::DeliveredToSubnet, "delivered_to_subnet"),
        (FlowDisposition::ExitsNetwork, "exits_network"),
        (FlowDisposition::DeniedOut, "denied_out"),
        (FlowDisposition::NeighborUnreachable, "neighbor_unreachable"),
        (FlowDisposition::Loop, "loop"),
        (FlowDisposition::InsufficientInfo, "insufficient_info"),
    ] {
        assert_eq!(disposition_name(disp), expected);
    }

    for (kind, expected) in [
        (StructureKind::Ipv6Acl, "ipv6_acl"),
        (StructureKind::PrefixList, "prefix_list"),
        (StructureKind::RoutePolicy, "route_policy"),
        (StructureKind::Vrf, "vrf"),
        (StructureKind::Vlan, "vlan"),
        (StructureKind::Interface, "interface"),
        (StructureKind::NetworkObjectGroup, "network_object_group"),
        (StructureKind::ServiceObjectGroup, "service_object_group"),
        (StructureKind::CommunityList, "community_list"),
        (StructureKind::AsPathAccessList, "as_path_access_list"),
        (StructureKind::NatPool, "nat_pool"),
        (StructureKind::PbrPolicy, "pbr_policy"),
        (StructureKind::SecurityZone, "security_zone"),
        (StructureKind::FirewallPolicy, "firewall_policy"),
        (StructureKind::LbPool, "lb_pool"),
        (StructureKind::VirtualServer, "virtual_server"),
        (StructureKind::NacUserRole, "nac_user_role"),
    ] {
        assert_eq!(structure_kind_name(kind), expected);
    }
}

#[test]
fn next_hop_and_start_location_formatting() {
    assert_eq!(
        unpack_next_hop(&RibNextHop::Interface {
            interface: "Eth1".to_string()
        })
        .0,
        "interface"
    );
    assert_eq!(
        unpack_next_hop(&RibNextHop::InterfaceAndIp {
            interface: "Eth1".to_string(),
            address: v4_ip("192.0.2.1"),
        })
        .0,
        "interface_and_ip"
    );
    let vrf_nh = unpack_next_hop(&RibNextHop::NextVrf {
        vrf: "BLUE".to_string(),
    });
    assert_eq!(vrf_nh.0, "next_vrf");
    assert_eq!(vrf_nh.3.as_deref(), Some("BLUE"));
    assert_eq!(
        format_start_location(&StartLocation::interface("r1", "Gi0/0")),
        "r1[Gi0/0]"
    );
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn adaptive_indices_and_rle_helper_cover_constant_and_widening_transitions() {
    let mut const_col = AdaptiveIndices::Empty;
    for _ in 0..5 {
        const_col.push(0, 5);
    }
    let col = const_col.into_column(vec![AnswerValue::from("default")]);
    assert_eq!(col.len(), 5);
    for i in 0..5 {
        assert_eq!(col.value_at(i), &AnswerValue::from("default"));
    }
    assert_eq!(AdaptiveIndices::Empty.into_column(Vec::new()).len(), 0);

    let mut u8_col = AdaptiveIndices::Empty;
    for v in [0, 0, 1] {
        u8_col.push(v, 4);
    }
    let col_u8 = u8_col.into_column(vec![AnswerValue::from(10_u32), AnswerValue::from(20_u32)]);
    assert_eq!(col_u8.len(), 3);
    assert_eq!(col_u8.value_at(0), &AnswerValue::from(10_u32));
    assert_eq!(col_u8.value_at(1), &AnswerValue::from(10_u32));
    assert_eq!(col_u8.value_at(2), &AnswerValue::from(20_u32));

    let mut u16_col = AdaptiveIndices::Empty;
    u16_col.push(0, 2);
    u16_col.push(300, 2);
    let col_u16 = u16_col.into_column((0..301_u32).map(AnswerValue::from).collect());
    assert_eq!(col_u16.value_at(0), &AnswerValue::from(0_u32));
    assert_eq!(col_u16.value_at(1), &AnswerValue::from(300_u32));

    assert_eq!(rle_or_constant_column(Vec::new(), Vec::new(), 0).len(), 0);
    assert_eq!(
        rle_or_constant_column(vec![3], vec![AnswerValue::from("r1")], 3).value_at(2),
        &AnswerValue::from("r1")
    );
    let multi = rle_or_constant_column(
        vec![2, 5],
        vec![AnswerValue::from("r1"), AnswerValue::from("r2")],
        5,
    );
    assert_eq!(multi.value_at(1), &AnswerValue::from("r1"));
    assert_eq!(multi.value_at(2), &AnswerValue::from("r2"));
    assert_eq!(multi.value_at(4), &AnswerValue::from("r2"));
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn routes_question_segmented_rle_matches_row_table_bit_for_bit() {
    let mut snapshot = NetworkSnapshot::new();
    for dev_idx in 0u8..4 {
        let mut cfg = NeutralConfig::new();
        add_v4_iface(&mut cfg, "Eth0", &format!("10.0.{dev_idx}.1/24"));
        for r in 0u16..600 {
            let (b2, b3) = (
                u8::try_from(r / 256).expect("b2"),
                u8::try_from(r % 256).expect("b3"),
            );
            cfg.routing_mut().static_routes.push(static_route(
                &format!("192.168.{b2}.{b3}/32"),
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(10, 0, dev_idx, 254)),
                },
            ));
        }
        snapshot =
            snapshot.with_device(format!("r{dev_idx}"), NeutralDeviceConfig::from_model(cfg));
    }

    let dp = Dataplane::from_snapshot(&snapshot);
    let seg_table = RoutesQuestion::new().execute(&dp);
    assert!(seg_table.len() >= 2_400);
    assert!(!seg_table.is_materialized());

    let row_table = build_expected_routes_table(&dp, None, &[], None);
    assert_eq!(seg_table.len(), row_table.len());
    assert_eq!(seg_table, row_table);
    for idx in [0, seg_table.len() / 2, seg_table.len() - 1] {
        assert_eq!(seg_table.row_at(idx), row_table.row_at(idx));
    }
    assert!(seg_table.iter().eq(row_table.iter()));
    assert!(!seg_table.is_materialized());

    let limited = RoutesQuestion::new().with_limit(700).execute(&dp);
    let mut expected_limited = row_table.clone();
    expected_limited.truncate_rows(700);
    assert_eq!(limited, expected_limited);
    assert_eq!(
        limited.to_json_value().expect("limited json"),
        expected_limited.to_json_value().expect("exp limited json")
    );

    let mut trunc_lazy = seg_table;
    trunc_lazy.truncate_rows(1_500);
    let mut expected_trunc = row_table;
    expected_trunc.truncate_rows(1_500);
    assert!(!trunc_lazy.is_materialized());
    assert_eq!(trunc_lazy.len(), 1_500);
    assert_eq!(trunc_lazy, expected_trunc);
    assert_eq!(
        trunc_lazy.to_json_value().expect("trunc lazy json"),
        expected_trunc.to_json_value().expect("exp trunc json")
    );
    assert!(!dp.has_unpacked_ribs());
}

#[test]
#[allow(clippy::type_complexity)]
fn routes_question_lazy_segmented_filters_limit_and_json_parity() {
    let mut snapshot = NetworkSnapshot::new();
    for dev_idx in 0u8..5 {
        let mut cfg = NeutralConfig::new();
        add_v4_iface(&mut cfg, "Eth0", &format!("10.10.{dev_idx}.1/24"));
        for r in 0u16..550 {
            let (b2, b3) = (
                u8::try_from(r / 256).expect("b2"),
                u8::try_from(r % 256).expect("b3"),
            );
            let nh = if r % 10 == 0 {
                StaticRouteNextHop::Discard
            } else {
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(10, 10, dev_idx, 254)),
                }
            };
            let mut sr = static_route(&format!("198.51.{b2}.{b3}/32"), nh);
            sr.admin_distance = Some(if r % 2 == 0 { 1 } else { 5 });
            sr.tag = (r % 5 == 0).then_some(u32::from(r) + 100);
            cfg.routing_mut().static_routes.push(sr);
        }
        snapshot =
            snapshot.with_device(format!("r{dev_idx}"), NeutralDeviceConfig::from_model(cfg));
    }

    let dp = Dataplane::from_snapshot(&snapshot);
    let target_pfx = ip_pfx("198.51.0.10/32");
    let cases: [(
        RoutesQuestion,
        Option<IrIpPrefix>,
        &[RouteProtocol],
        Option<usize>,
        usize,
        bool,
    ); 4] = [
        (
            RoutesQuestion::new().with_limit(2_200),
            None,
            &[],
            Some(2_200),
            2_200,
            true,
        ),
        (
            RoutesQuestion::new().with_protocols(vec![RouteProtocol::Static]),
            None,
            &[RouteProtocol::Static],
            None,
            2_750,
            true,
        ),
        (
            RoutesQuestion::new().with_prefix(target_pfx),
            Some(target_pfx),
            &[],
            None,
            5,
            true,
        ),
        (
            RoutesQuestion::new()
                .with_prefix(target_pfx)
                .with_protocols(vec![RouteProtocol::Static])
                .with_limit(3),
            Some(target_pfx),
            &[RouteProtocol::Static],
            Some(3),
            3,
            false,
        ),
    ];
    for (q, pfx, protos, limit, expected_len, check_unmat) in cases {
        let actual = q.execute(&dp);
        let expected = build_expected_routes_table(&dp, pfx, protos, limit);
        assert_eq!(actual.len(), expected_len);
        if check_unmat {
            assert!(!actual.is_materialized());
        }
        assert_eq!(actual, expected);
        assert_eq!(
            actual.to_json_value().expect("actual json"),
            expected.to_json_value().expect("expected json")
        );
        if check_unmat {
            assert!(!actual.is_materialized());
        }
    }
    assert!(!dp.has_unpacked_ribs());
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn filter_line_reachability_detects_zone_policy_shadowing_and_filters_by_policy_name() {
    let mut model = NeutralConfig::new();
    for (z, iface) in [("TRUST", "port1"), ("DMZ", "port2"), ("UNTRUST", "port3")] {
        model
            .security_mut()
            .security_zones
            .insert(z.to_string(), SecurityZone::new(z).with_interface(iface));
    }
    model.security_mut().zone_policies.extend([
        Arc::new(
            ZonePolicyRule::new("trust-low-half", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix(ip_pfx("10.0.0.0/25")),
        ),
        Arc::new(
            ZonePolicyRule::new("trust-high-half", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix(ip_pfx("10.0.0.128/25")),
        ),
        Arc::new(
            ZonePolicyRule::new("trust-shadowed-24", AclAction::Deny)
                .with_src_zone("TRUST")
                .with_dst_zone("UNTRUST")
                .with_src_prefix(ip_pfx("10.0.0.0/24")),
        ),
        Arc::new(
            ZonePolicyRule::new("dmz-allow-all", AclAction::Permit)
                .with_src_zone("DMZ")
                .with_dst_zone("UNTRUST"),
        ),
        Arc::new(
            ZonePolicyRule::new("dmz-shadowed-https", AclAction::Deny)
                .with_src_zone("DMZ")
                .with_dst_zone("UNTRUST")
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(PortRange::single(443)),
        ),
        Arc::new(
            ZonePolicyRule::new("trust-to-dmz-ssh", AclAction::Permit)
                .with_src_zone("TRUST")
                .with_dst_zone("DMZ")
                .with_application("ssh"),
        ),
    ]);

    let snapshot =
        NetworkSnapshot::new().with_device("fw1", NeutralDeviceConfig::from_model(model));
    let all = FilterLineReachabilityQuestion::new()
        .execute(&snapshot)
        .expect("flr");
    assert_eq!(all.len(), 2);

    assert_row_cols!(
        all.rows()[0],
        "node" => "fw1",
        "filter_name" => "DMZ->UNTRUST",
        "address_family" => "zone_policy",
        "unreachable_line_index" => 4usize,
        "unreachable_line_name" => "dmz-shadowed-https",
        "blocking_lines" => vec![AnswerValue::from(3usize)],
        "independently_unmatchable" => false,
    );
    assert_row_cols!(
        all.rows()[1],
        "filter_name" => "TRUST->UNTRUST",
        "unreachable_line_index" => 2usize,
        "unreachable_line_name" => "trust-shadowed-24",
        "blocking_lines" => vec![AnswerValue::from(0usize), AnswerValue::from(1usize)],
    );

    let filtered = FilterLineReachabilityQuestion::new()
        .with_filters(vec!["TRUST->UNTRUST".to_string()])
        .execute(&snapshot)
        .expect("filtered flr");
    assert_eq!(filtered.len(), 1);
    assert_row_cols!(
        filtered.rows()[0],
        "filter_name" => "TRUST->UNTRUST",
        "unreachable_line_name" => "trust-shadowed-24",
    );
}

#[test]
fn filter_line_reachability_deduplicates_identical_fortios_zone_policies_across_firewalls() {
    let shared_rules = vec![
        Arc::new(
            ZonePolicyRule::new("allow-corp-web", AclAction::Permit)
                .with_src_zone("LAN")
                .with_dst_zone("WAN")
                .with_src_object_group("CORP_SUBNETS")
                .with_application("https"),
        ),
        Arc::new(
            ZonePolicyRule::new("shadowed-branch-web", AclAction::Deny)
                .with_src_zone("LAN")
                .with_dst_zone("WAN")
                .with_src_prefix(ip_pfx("10.10.1.0/24"))
                .with_application("https"),
        ),
    ];
    let build_fw = |corp_cidr: &str| {
        let mut m = NeutralConfig::new();
        for z in ["LAN", "WAN"] {
            m.security_mut()
                .security_zones
                .insert(z.to_string(), SecurityZone::new(z));
        }
        m.security_mut().network_object_groups.insert(
            "CORP_SUBNETS".to_string(),
            Arc::new(
                NetworkObjectGroup::new("CORP_SUBNETS".to_string())
                    .with_prefixes(vec![v4_pfx(corp_cidr)]),
            ),
        );
        m.security_mut().zone_policies.clone_from(&shared_rules);
        NeutralDeviceConfig::from_model(m)
    };

    let mut snapshot = NetworkSnapshot::new();
    for i in 0..20 {
        snapshot = snapshot.with_device(format!("fgt-{i:02}"), build_fw("10.10.0.0/16"));
    }
    snapshot = snapshot.with_device("fgt-distinct", build_fw("10.20.0.0/16"));

    let table = FilterLineReachabilityQuestion::new()
        .execute(&snapshot)
        .expect("fleet flr");
    assert_eq!(table.len(), 20);
    for row in table.rows() {
        assert_ne!(
            row.get("node"),
            Some(&AnswerValue::from("fgt-distinct")),
            "distinct object-group resolution must not collide with cached template"
        );
        assert_row_cols!(
            row,
            "filter_name" => "LAN->WAN",
            "address_family" => "zone_policy",
            "unreachable_line_index" => 1usize,
            "blocking_lines" => vec![AnswerValue::from(0usize)],
        );
    }
}

#[test]
fn differential_reachability_replays_dscp_ttl_packet_meta_witness() {
    let make_snap = |permit_ef_gtsm: bool| {
        let mut r1 = NeutralConfig::new();
        let mut g0 = hier_config_ir::NeutralInterface::new("GigabitEthernet0/0");
        g0.l3_mut().ipv4_addresses.push(v4_pfx("10.1.0.1/24"));
        g0.security_mut().ingress_ipv4_acl = Some("QOS_GTSM".to_owned());
        r1.interfaces.insert("GigabitEthernet0/0".to_owned(), g0);

        let mut g1 = hier_config_ir::NeutralInterface::new("GigabitEthernet0/1");
        g1.l3_mut().ipv4_addresses.push(v4_pfx("10.2.0.1/24"));
        r1.interfaces.insert("GigabitEthernet0/1".to_owned(), g1);

        let mut lines = Vec::new();
        if permit_ef_gtsm {
            let mut permit = hier_config_ir::AclLine::new(AclAction::Permit);
            permit.dscps = vec![46];
            permit.ttl = Some(TtlMatch::eq(255));
            lines.push(permit);
        }
        lines.push(hier_config_ir::AclLine::new(AclAction::Deny));
        r1.security_mut().ipv4_acls.insert(
            "QOS_GTSM".to_owned(),
            hier_config_ir::IpAccessList {
                name: "QOS_GTSM".to_owned(),
                lines,
            },
        );
        NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1))
    };

    let ref_dp = Dataplane::from_snapshot(&make_snap(false));
    let cand_dp = Dataplane::from_snapshot(&make_snap(true));

    let table = DifferentialReachabilityQuestion::new()
        .with_start_location(StartLocation::interface("r1", "GigabitEthernet0/0"))
        .with_headers(HeaderConstraint {
            dst_prefixes: vec![HsIpPrefix::V4(
                HsIpv4Prefix::new(Ipv4Addr::new(10, 2, 0, 10), 32).expect("pfx"),
            )],
            ..HeaderConstraint::default()
        })
        .execute(&ref_dp, &cand_dp)
        .expect("diff");
    assert_eq!(table.len(), 1);
    let row = &table.rows()[0];
    assert_row_cols!(
        row,
        "change" => "increased",
        "reference_disposition" => "denied_in",
        "candidate_disposition" => "delivered_to_subnet",
        "reference_trace_count" => 1_i64,
        "candidate_trace_count" => 1_i64,
    );
    assert!(
        matches!(row.get("candidate_traces"), Some(AnswerValue::List(t)) if t.len() == 1),
        "candidate traces must be reported"
    );

    let dst_only = HeaderConstraint {
        dst_prefixes: vec![HsIpPrefix::V4(
            HsIpv4Prefix::new(Ipv4Addr::new(10, 2, 0, 10), 32).expect("pfx"),
        )],
        ..HeaderConstraint::default()
    };
    let base = DifferentialReachabilityQuestion::new()
        .with_start_location(StartLocation::interface("r1", "GigabitEthernet0/0"))
        .with_headers(dst_only);
    let unfiltered = base
        .clone()
        .with_ignore_filters(true)
        .execute(&ref_dp, &cand_dp)
        .expect("ignore filters");
    assert!(unfiltered.is_empty(), "filters are the only difference");

    let inverted = base
        .clone()
        .with_invert_search(true)
        .execute(&ref_dp, &cand_dp)
        .expect("invert");
    assert!(
        inverted.rows().iter().all(|r| r.get("change") != Some(&AnswerValue::from("increased"))
            || !matches!(r.get("witness_flow"), Some(AnswerValue::Map(m)) if m.get("dst_ip") == Some(&AnswerValue::from("10.2.0.10")))),
        "inverted search must not return the excluded destination"
    );

    let capped = base
        .with_max_traces(0)
        .execute(&ref_dp, &cand_dp)
        .expect("capped");
    assert!(
        capped.rows().iter().all(
            |r| matches!(r.get("candidate_traces"), Some(AnswerValue::List(t)) if t.is_empty())
        )
    );
}

#[test]
fn header_constraint_dscp_ttl_tracked_serde_and_bdd_fdd_encoding() {
    let hc = HeaderConstraint::ipv4()
        .with_dscp(46)
        .with_ttl_range((1, 10))
        .with_tracked(true);
    let json = serde_json::to_string(&hc).expect("serialize");
    let back: HeaderConstraint = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back, hc);

    let mut bdd = BddArena::new();
    let bdd_id = hc.encode(&mut bdd).expect("encode bdd");
    let witness = HeaderSpace::sat_witness(&bdd, bdd_id).expect("sat witness");
    assert_eq!(witness.meta.dscp, 46);
    assert!(witness.meta.ttl.is_some_and(|t| (1..=10).contains(&t)));
    assert!(witness.meta.tracked);

    let mut fdd = FddArena::new();
    let fdd_id = hc.encode_ipv4_fdd(&mut fdd).expect("encode fdd");
    let (_, meta) = fdd.sat_flow_with_meta(fdd_id).expect("fdd witness");
    assert_eq!(meta.dscp, 46);
    assert!(meta.ttl.is_some_and(|t| (1..=10).contains(&t)));
    assert!(meta.tracked);
}

#[test]
fn filter_questions_hydrate_fqdn_resolutions_and_guard_direct_witness_on_dscp() {
    use hier_config_ir::{
        AclLine, DeviceConfig, IpAccessList, Ipv4Prefix as IrIpv4Prefix, NetworkObjectGroup,
        NeutralConfig, ResidualConfig,
    };

    let mut cfg = NeutralConfig::new();
    let sec = cfg.security_mut();
    sec.network_object_groups.insert(
        "API_HOSTS".to_string(),
        Arc::new(
            NetworkObjectGroup::new("API_HOSTS".to_string())
                .with_fqdns(vec!["api.example.com".to_string()]),
        ),
    );
    let mut line = AclLine::new(AclAction::Permit);
    line.dst_object_group = Some("API_HOSTS".to_string());
    sec.ipv4_acls.insert(
        "FQDN_ACL".to_string(),
        IpAccessList {
            name: "FQDN_ACL".to_string(),
            lines: vec![line],
        },
    );

    // ACL with DSCP EF (46) match on line 0: querying with DSCP 0 must NOT
    // falsely short-circuit permit via direct_header_witness.
    let mut ef_line = AclLine::new(AclAction::Permit);
    ef_line.dscps = vec![46];
    sec.ipv4_acls.insert(
        "DSCP_ACL".to_string(),
        IpAccessList {
            name: "DSCP_ACL".to_string(),
            lines: vec![ef_line],
        },
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", DeviceConfig::new(cfg, ResidualConfig::default()))
        .with_fqdn_resolution(
            "api.example.com",
            vec![IrIpPrefix::V4(
                IrIpv4Prefix::new(Ipv4Addr::new(198, 51, 100, 42), 32).expect("v4 pfx"),
            )],
        );

    // TestFiltersQuestion sees resolved FQDN IP as permitted.
    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
        ip_protocol: 6,
        src_port: 12345,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    let tf = TestFiltersQuestion::new(flow)
        .with_filters(vec!["FQDN_ACL".to_string()])
        .execute(&snap);
    assert_eq!(tf.len(), 1);
    assert_eq!(
        tf.rows()[0].get("action").and_then(AnswerValue::as_str),
        Some("permit")
    );

    // SearchFiltersQuestion finds FQDN permit witness.
    let sf_fqdn = SearchFiltersQuestion::new(AclAction::Permit)
        .with_filters(vec!["FQDN_ACL".to_string()])
        .execute(&snap)
        .expect("search FQDN_ACL");
    assert_eq!(sf_fqdn.len(), 1);

    // SearchFiltersQuestion on DSCP_ACL with DSCP=0 must NOT match permit.
    let sf_dscp0 = SearchFiltersQuestion::new(AclAction::Permit)
        .with_filters(vec!["DSCP_ACL".to_string()])
        .with_headers(HeaderConstraint::ipv4().with_dscp(0))
        .execute(&snap)
        .expect("search DSCP_ACL dscp=0");
    assert_eq!(sf_dscp0.len(), 0);

    // SearchFiltersQuestion on DSCP_ACL with DSCP=46 DOES match permit.
    let sf_dscp46 = SearchFiltersQuestion::new(AclAction::Permit)
        .with_filters(vec!["DSCP_ACL".to_string()])
        .with_headers(HeaderConstraint::ipv4().with_dscp(46))
        .execute(&snap)
        .expect("search DSCP_ACL dscp=46");
    assert_eq!(sf_dscp46.len(), 1);
}

#[test]
fn search_filters_differential_reports_changed_flows_per_direction() {
    use hier_config_ir::{
        AclLine, DeviceConfig, IpAccessList, Ipv4Prefix as IrIpv4Prefix, NeutralConfig,
        ResidualConfig,
    };

    let host = IrIpv4Prefix::new(Ipv4Addr::new(192, 0, 2, 10), 32).expect("pfx");
    let make_snap = |deny_host: bool, extra_acl: bool| {
        let mut cfg = NeutralConfig::new();
        let sec = cfg.security_mut();
        let mut lines = Vec::new();
        if deny_host {
            let mut deny = AclLine::new(AclAction::Deny);
            deny.dst_prefix = Some(host);
            lines.push(deny);
        }
        lines.push(AclLine::new(AclAction::Permit));
        sec.ipv4_acls.insert(
            "EDGE".to_string(),
            IpAccessList {
                name: "EDGE".to_string(),
                lines,
            },
        );
        sec.ipv4_acls.insert(
            "SAME".to_string(),
            IpAccessList {
                name: "SAME".to_string(),
                lines: vec![AclLine::new(AclAction::Permit)],
            },
        );
        if extra_acl {
            sec.ipv4_acls.insert(
                "NEW".to_string(),
                IpAccessList {
                    name: "NEW".to_string(),
                    lines: vec![],
                },
            );
        }
        NetworkSnapshot::new().with_device("r1", DeviceConfig::new(cfg, ResidualConfig::default()))
    };
    let reference = make_snap(true, false);
    let candidate = make_snap(false, true);

    // Candidate drops the host deny: only an "increased" row, on EDGE only.
    let table = SearchFiltersQuestion::new(AclAction::Permit)
        .execute_differential(&candidate, &reference)
        .expect("diff");
    assert_eq!(table.len(), 1);
    let row = &table.rows()[0];
    assert_row_cols!(
        row,
        "node" => "r1",
        "filter_name" => "EDGE",
        "address_family" => "ipv4",
        "change" => "increased",
        "candidate_action" => "permit",
        "reference_action" => "deny",
    );
    assert_eq!(
        row.get("reference_matched_line"),
        Some(&AnswerValue::UInt(0))
    );

    // Swapping snapshots flips the direction.
    let swapped = SearchFiltersQuestion::new(AclAction::Permit)
        .execute_differential(&reference, &candidate)
        .expect("swapped");
    assert_eq!(swapped.len(), 1);
    assert_row_cols!(&swapped.rows()[0], "change" => "decreased");

    // Header space excluding the changed host yields no difference; IPv6-only
    // headers skip the IPv4 ACLs entirely.
    let elsewhere = HeaderConstraint {
        dst_prefixes: vec![HsIpPrefix::V4(
            HsIpv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("pfx"),
        )],
        ..HeaderConstraint::default()
    };
    for headers in [elsewhere, HeaderConstraint::ipv6()] {
        assert!(
            SearchFiltersQuestion::new(AclAction::Permit)
                .with_headers(headers)
                .execute_differential(&candidate, &reference)
                .expect("scoped")
                .is_empty()
        );
    }

    // Nodes absent from the reference are skipped.
    assert!(
        SearchFiltersQuestion::new(AclAction::Deny)
            .execute_differential(&candidate, &NetworkSnapshot::new())
            .expect("empty ref")
            .is_empty()
    );
}
