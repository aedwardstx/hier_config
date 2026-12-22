//! Integration tests for Wave 1.6 "Show Your Work" Provenance Citations,
//! BGP/RIB winning-reason codes, uniform `NetworkAuditSuite` epistemic verdicts,
//! and unknowns classifier false-positive suppression.

use std::net::{IpAddr, Ipv4Addr};

use crate::common::hs_v4;
use hier_config_codecs::lower_tree;
use hier_config_control_plane::BgpRoute;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, StartLocation};
use hier_config_ir::{BgpOrigin, DEFAULT_VRF, DeviceConfig, IpPrefix};
use hier_config_questions::{EndpointSelector, NetworkAssertion, NetworkAuditSuite};
use hier_config_questions_core::{
    AnswerValue, BgpRibQuestion, CitationKind, EpistemicVerdict, HeaderConstraint,
    ReachabilityQuestion, ResidualCategory, ResidualImpact, RoutesQuestion, TestFiltersQuestion,
    TracerouteQuestion, UnknownsLedger, classify_residual_lineage, compute_bgp_winning_reason,
    resolve_stanza_citation, resolve_stanza_in_text,
};
use hier_config_symbolic::{Flow, TcpFlags};
use hier_config_topology::NetworkSnapshot;

fn lower_with_source(platform: Platform, file: &str, text: &str) -> DeviceConfig {
    let tree = Tree::from_str(platform, text).expect("parse config");
    lower_tree(&tree)
        .expect("lower config")
        .with_raw_source(Some(file.to_string()), text)
}

const fn tcp_flow(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port: 50000,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

#[test]
fn ios_acl_drop_nat_pbr_static_route_and_audit_citations() {
    let r1_cfg = "\
hostname r1
!
ip access-list extended EDGE_IN
 10 permit tcp 10.1.0.0 0.0.0.255 10.2.0.0 0.0.0.255 eq 443
 20 deny tcp 10.1.0.0 0.0.0.255 10.2.0.0 0.0.0.255 eq 23
 30 permit ip any any
!
ip access-list extended PBR_MATCH
 10 permit tcp 10.1.0.0 0.0.0.255 10.9.0.0 0.0.0.255 eq 8080
!
route-map PBR_REDIRECT permit 10
 match ip address PBR_MATCH
 set ip next-hop 10.0.0.2
!
ip nat inside source static 10.1.0.10 198.51.100.10
!
interface GigabitEthernet0/0
 ip address 10.1.0.1 255.255.255.0
 ip access-group EDGE_IN in
 ip policy route-map PBR_REDIRECT
 ip nat inside
 no shutdown
!
interface GigabitEthernet0/1
 ip address 10.0.0.1 255.255.255.0
 ip nat outside
 no shutdown
!
ip route 10.2.0.0 255.255.255.0 10.0.0.2
";
    let r2_cfg = "\
hostname r2
!
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/1
 ip address 10.2.0.1 255.255.255.0
 no shutdown
!
ip route 10.1.0.0 255.255.255.0 10.0.0.1
";

    let d1 = lower_with_source(Platform::CiscoIos, "configs/r1.cfg", r1_cfg);
    let d2 = lower_with_source(Platform::CiscoIos, "configs/r2.cfg", r2_cfg);

    let mut snap = NetworkSnapshot::new();
    snap.insert_devices([("r1".to_string(), d1), ("r2".to_string(), d2)]);
    let dp = Dataplane::from_snapshot(&snap);

    // 1. TestFiltersQuestion resolves exact ACL line citation for telnet drop (line 5).
    let tf = TestFiltersQuestion::new(tcp_flow(
        Ipv4Addr::new(10, 1, 0, 5),
        Ipv4Addr::new(10, 2, 0, 5),
        23,
    ))
    .with_nodes(vec!["r1".to_string()])
    .with_filters(vec!["EDGE_IN".to_string()])
    .execute(&snap);
    assert_eq!(tf.len(), 1);
    let cit_val = tf.rows()[0].get("citation").expect("citation col");
    let AnswerValue::Map(map) = cit_val else {
        panic!("expected citation Map, got {cit_val:?}");
    };
    assert_eq!(
        map.get("location").and_then(AnswerValue::as_str),
        Some("r1.cfg:L5")
    );
    assert!(
        map.get("stanza")
            .and_then(AnswerValue::as_str)
            .is_some_and(|s| s.contains("20 deny tcp"))
    );

    // 2. TracerouteQuestion attaches ACL drop citation on telnet flow.
    let tr = TracerouteQuestion::new(
        StartLocation::interface("r1", "GigabitEthernet0/0"),
        tcp_flow(Ipv4Addr::new(10, 1, 0, 5), Ipv4Addr::new(10, 2, 0, 5), 23),
    )
    .execute(&dp);
    assert!(!tr.is_empty());
    let AnswerValue::List(cits) = tr.rows()[0].get("citations").expect("citations col") else {
        panic!("expected citations List");
    };
    assert!(
        cits.iter().any(|c| matches!(
            c,
            AnswerValue::Map(m) if m.get("location").and_then(AnswerValue::as_str) == Some("r1.cfg:L5")
        )),
        "expected ACL drop citation r1.cfg:L5 in traceroute output: {cits:?}"
    );

    // 3. ReachabilityQuestion attaches citations on witness trace.
    let reach = ReachabilityQuestion::new()
        .with_start_location(StartLocation::interface("r1", "GigabitEthernet0/0"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_src_ipv4(hs_v4(10, 1, 0, 5, 32))
                .with_dst_ipv4(hs_v4(10, 2, 0, 5, 32))
                .with_ip_protocol(6)
                .with_dst_port(hier_config_symbolic::PortRange::single(23)),
        )
        .execute(&dp)
        .expect("reachability");
    assert!(!reach.is_empty());
    let AnswerValue::List(r_cits) = reach.rows()[0].get("citations").expect("reach citations")
    else {
        panic!("expected citations List");
    };
    assert!(!r_cits.is_empty());

    // 4. RoutesQuestion::execute_with_citations resolves static route citation + winning_reason.
    let routes = RoutesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_prefix("10.2.0.0/24".parse().expect("pfx"))
        .execute_with_citations(&dp);
    assert_eq!(routes.len(), 1);
    assert_eq!(
        routes.rows()[0]
            .get("winning_reason")
            .and_then(AnswerValue::as_str),
        Some("admin_distance")
    );
    let AnswerValue::Map(sr_map) = routes.rows()[0].get("citation").expect("route citation") else {
        panic!("expected static route citation Map");
    };
    assert_eq!(
        sr_map.get("location").and_then(AnswerValue::as_str),
        Some("r1.cfg:L29")
    );

    // 5. Direct NAT & PBR stanza citations resolve exact lines.
    let nat_cit =
        resolve_stanza_citation(&snap, "r1", CitationKind::NatRule, "198.51.100.10", None)
            .expect("resolve NAT rule");
    assert_eq!(nat_cit.line_start, 15);
    assert!(nat_cit.stanza.contains("ip nat inside source static"));

    let pbr_cit = resolve_stanza_citation(
        &snap,
        "r1",
        CitationKind::PbrPolicy,
        "PBR_REDIRECT",
        Some("10"),
    )
    .expect("resolve PBR route-map");
    assert_eq!(pbr_cit.line_start, 11);
    assert_eq!(pbr_cit.line_end, 13);
    assert!(pbr_cit.stanza.contains("set ip next-hop 10.0.0.2"));

    // 6. NetworkAuditSuite failure attaches exact ACL drop citation to AuditFinding!
    let suite = NetworkAuditSuite::new().with_assertion(
        "telnet_must_reach",
        NetworkAssertion::NetworkCanReach {
            src: EndpointSelector::interface("r1", "GigabitEthernet0/0"),
            dst: EndpointSelector::network("10.2.0.0/24".parse().expect("dst")),
            headers: Some(
                HeaderConstraint::ipv4()
                    .with_src_ipv4(hs_v4(10, 1, 0, 5, 32))
                    .with_ip_protocol(6)
                    .with_dst_port(hier_config_symbolic::PortRange::single(23)),
            ),
            require_all_headers: false,
        },
    );
    let report = suite.evaluate(&snap, &dp);
    let finding = report.finding("telnet_must_reach").expect("finding");
    assert!(!finding.passed);
    assert!(
        finding
            .citations
            .iter()
            .any(|c| c.device == "r1" && c.line_start == 5 && c.stanza.contains("20 deny tcp")),
        "expected AuditFinding citation on r1 line 5, got {:?}",
        finding.citations
    );
}

#[test]
fn eos_junos_fortios_multi_vendor_citations_and_bgp_winning_reasons() {
    // 1. Arista EOS BGP neighbor + ACL
    let eos_cfg = "\
hostname leaf1
!
ip access-list ACL_V4
   10 permit tcp any any eq 443
   20 deny ip any any
!
interface Ethernet1
   no switchport
   ip address 10.10.0.1/30
!
router bgp 65100
   router-id 1.1.1.1
   neighbor 10.10.0.2 remote-as 65200
   neighbor 10.10.0.2 description UPSTREAM_SPINE
   network 10.100.0.0/24
!
";
    let eos_bgp = resolve_stanza_in_text(
        "leaf1",
        Some("leaf1.eos"),
        eos_cfg,
        CitationKind::BgpNeighbor,
        "10.10.0.2",
        None,
    )
    .expect("EOS BGP neighbor citation");
    assert_eq!(eos_bgp.line_start, 13);
    assert_eq!(eos_bgp.line_end, 14);
    assert!(eos_bgp.stanza.contains("remote-as 65200"));

    // 2. Juniper Junos hierarchical firewall filter term + BGP neighbor
    let junos_cfg = "\
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.20.0.1/30;
            }
        }
    }
}
firewall {
    family inet {
        filter EDGE_V4 {
            term ALLOW_HTTPS {
                from {
                    protocol tcp;
                    destination-port 443;
                }
                then accept;
            }
            term DROP_ALL {
                then discard;
            }
        }
    }
}
";
    let junos_term = resolve_stanza_in_text(
        "mx1",
        Some("mx1.conf"),
        junos_cfg,
        CitationKind::Acl,
        "EDGE_V4",
        Some("DROP_ALL"),
    )
    .expect("Junos hierarchical term citation");
    assert_eq!(junos_term.line_start, 20);
    assert_eq!(junos_term.line_end, 22);
    assert!(junos_term.stanza.contains("then discard;"));

    // 3. FortiOS firewall policy + BGP neighbor
    let fortios_cfg = "\
config firewall policy
    edit 42
        set name \"ALLOW_WEB\"
        set srcintf \"port1\"
        set dstintf \"port2\"
        set action accept
    next
end
config router bgp
    set as 65300
    config neighbor
        edit \"10.30.0.2\"
            set remote-as 65400
        next
    end
end
";
    let fgt_pol = resolve_stanza_in_text(
        "fg1",
        Some("fg1.conf"),
        fortios_cfg,
        CitationKind::ZonePolicy,
        "ALLOW_WEB",
        None,
    )
    .expect("FortiOS zone policy citation");
    assert_eq!(fgt_pol.line_start, 2);
    assert_eq!(fgt_pol.line_end, 7);

    let fgt_bgp = resolve_stanza_in_text(
        "fg1",
        Some("fg1.conf"),
        fortios_cfg,
        CitationKind::BgpNeighbor,
        "10.30.0.2",
        None,
    )
    .expect("FortiOS BGP neighbor citation");
    assert_eq!(fgt_bgp.line_start, 12);
    assert_eq!(fgt_bgp.line_end, 14);

    // 4. BGP best-path winning_reason tie-breaker codes across all RFC 4271 steps.
    let base = BgpRoute {
        prefix: "192.0.2.0/24".parse::<IpPrefix>().expect("pfx"),
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        is_ebgp: true,
        weight: 0,
        local_preference: 200,
        as_path: vec![65002],
        confed_as_path: Vec::new(),
        origin: BgpOrigin::Igp,
        med: 10,
        communities: std::collections::BTreeSet::new(),
        tag: None,
        origin_router_id: Ipv4Addr::new(1, 1, 1, 1),
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        locally_originated: false,
        aggregator: None,
        color: None,
        color2: None,
    };
    let lower_lp = BgpRoute {
        local_preference: 100,
        ..base.clone()
    };
    assert_eq!(compute_bgp_winning_reason(&base, &[lower_lp]), "local_pref");

    let longer_as = BgpRoute {
        as_path: vec![65002, 65003],
        ..base.clone()
    };
    assert_eq!(
        compute_bgp_winning_reason(&base, &[longer_as]),
        "as_path_len"
    );

    let worse_origin = BgpRoute {
        origin: BgpOrigin::Incomplete,
        ..base.clone()
    };
    assert_eq!(compute_bgp_winning_reason(&base, &[worse_origin]), "origin");

    let higher_med = BgpRoute {
        med: 50,
        ..base.clone()
    };
    assert_eq!(compute_bgp_winning_reason(&base, &[higher_med]), "med");

    let ibgp_cand = BgpRoute {
        is_ebgp: false,
        ..base.clone()
    };
    assert_eq!(
        compute_bgp_winning_reason(&base, &[ibgp_cand]),
        "ebgp_over_ibgp"
    );

    let higher_rid = BgpRoute {
        origin_router_id: Ipv4Addr::new(2, 2, 2, 2),
        ..base.clone()
    };
    assert_eq!(
        compute_bgp_winning_reason(&base, &[higher_rid]),
        "router_id"
    );

    // 5. BgpRibQuestion emits winning_reason + citation columns on converged EOS BGP snapshot.
    let spine_cfg = "\
hostname spine1
!
interface Ethernet1
   no switchport
   ip address 10.10.0.2/30
!
interface Loopback0
   ip address 10.200.0.1/24
!
router bgp 65200
   router-id 2.2.2.2
   neighbor 10.10.0.1 remote-as 65100
   network 10.200.0.0/24
!
";
    let mut snap = NetworkSnapshot::new();
    let leaf1 = lower_with_source(Platform::AristaEos, "leaf1.eos", eos_cfg);
    let spine1 = lower_with_source(Platform::AristaEos, "spine1.eos", spine_cfg);
    snap.insert_devices([("leaf1".to_string(), leaf1), ("spine1".to_string(), spine1)]);
    let dp = Dataplane::from_snapshot(&snap);
    let bgp_tbl = BgpRibQuestion::new()
        .with_nodes(vec!["leaf1".to_string()])
        .with_vrfs(vec![DEFAULT_VRF.to_string()])
        .execute(&dp);
    assert!(!bgp_tbl.is_empty());
    assert_eq!(
        bgp_tbl.rows()[0]
            .get("winning_reason")
            .and_then(AnswerValue::as_str),
        Some("sole_candidate")
    );
    let AnswerValue::Map(bgp_cit) = bgp_tbl.rows()[0].get("citation").expect("bgp citation") else {
        panic!("expected BGP citation Map");
    };
    assert_eq!(
        bgp_cit.get("location").and_then(AnswerValue::as_str),
        Some("leaf1.eos:L13-L14")
    );
}

#[test]
fn unknowns_classifier_suppresses_benign_hardware_tcam_and_preserves_strict_forwarding_residuals() {
    // Benign hardware / TCAM / logging / banner / cosmetic stanzas MUST NOT trigger Critical!
    let benign_cases: &[&[&str]] = &[
        &["hardware access-list tcam region racl 256"],
        &["hardware profile tcam feature mpls-ldp"],
        &["hardware counter feature mpls"],
        &["platform tcam-profile custom-bier"],
        &["sdm prefer dual-ipv4-and-ipv6 routing"],
        &["system tcam profile l2-l3-mpls"],
        &["logging message-counter mpls"],
        &["banner motd ^C mpls ip pim warning ^C"],
        &["snmp-server enable traps mpls ldp"],
        &[
            "interface Ethernet1",
            "description mpls ldp uplink to bier core",
        ],
        &["telemetry ietf subscription 10"],
        &["diagnostic bootup level minimal"],
    ];
    for case in benign_cases {
        let lineage: Vec<String> = case.iter().map(|s| (*s).to_string()).collect();
        let (cat, impact, _) = classify_residual_lineage(&lineage);
        assert_eq!(
            impact,
            ResidualImpact::Benign,
            "benign stanza {lineage:?} must not trigger Affecting/Critical (got {cat:?}/{impact:?})"
        );
        assert_eq!(cat, ResidualCategory::SystemOrManagement);
    }

    // True critical forwarding / control-plane residuals MUST remain Critical (Unverifiable)!
    let critical_cases: &[&[&str]] = &[
        &["ip multicast-routing"],
        &["interface Ethernet1", "ip pim sparse-mode"],
        &["mpls ldp router-id Loopback0"],
        &["segment-routing mpls"],
        &["router lisp"],
        &["vrf definition CORP", "mdt default 239.1.1.1"],
        &["bier", "domain 0"],
    ];
    for case in critical_cases {
        let lineage: Vec<String> = case.iter().map(|s| (*s).to_string()).collect();
        let (_, impact, _) = classify_residual_lineage(&lineage);
        assert_eq!(
            impact,
            ResidualImpact::Critical,
            "critical forwarding stanza {lineage:?} must remain Critical"
        );
    }

    // True affecting security / policy residuals MUST remain Affecting (Conditional)!
    let affecting_cases: &[&[&str]] = &[
        &[
            "ip access-list extended CUSTOM_UNMODELED",
            "10 permit tcp any any",
        ],
        &["interface Ethernet1", "ip policy route-map UNMODELED_PBR"],
        &["ip nat inside source route-map EXOTIC_NAT pool P1"],
    ];
    for case in affecting_cases {
        let lineage: Vec<String> = case.iter().map(|s| (*s).to_string()).collect();
        let (_, impact, _) = classify_residual_lineage(&lineage);
        assert_eq!(
            impact,
            ResidualImpact::Affecting,
            "affecting stanza {lineage:?} must remain Affecting"
        );
    }

    // End-to-end: device with benign TCAM profile yields Proven in UnknownsLedger & NetworkAuditSuite.
    let cfg = "\
hostname sw1
!
hardware profile tcam feature mpls-ldp
sdm prefer routing
logging buffered 65536
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
!
";
    let dev = lower_with_source(Platform::CiscoIos, "sw1.cfg", cfg);
    let mut snap = NetworkSnapshot::new();
    snap.insert_devices([("sw1".to_string(), dev)]);
    let ledger = UnknownsLedger::for_snapshot(&snap);
    assert_eq!(
        ledger.verdict,
        EpistemicVerdict::Proven,
        "benign hardware/TCAM/logging residuals must yield Proven, entries: {:?}",
        ledger.entries
    );
}
