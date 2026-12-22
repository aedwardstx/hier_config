//! Comprehensive vendor-neutral behavioral tests for `citations.rs`
//! (Wave 1.6 "Show Your Work" provenance & BGP/RIB winning-reason helpers).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_control_plane::BgpRoute;
use hier_config_core::Platform;
use hier_config_dataplane::{
    Dataplane, FlowDisposition, PbrRuleActionKind, Trace, TraceHop, TraceHopStep,
};
use hier_config_ir::BgpOrigin;
use hier_config_ir::{
    ConfigCitation, IpPrefix, Ipv4Prefix, NatDirection, NeutralConfig, NeutralDeviceConfig,
    SourceProvenance,
};
use hier_config_questions_core::{
    AnswerValue, CitationKind, bgp_pair_tie_break_reason, citation_to_answer_value,
    citations_for_trace, citations_for_trace_hop, compute_bgp_winning_reason,
    compute_rib_winning_reason, device_raw_source, resolve_route_citation, resolve_stanza_citation,
    resolve_stanza_in_text,
};
use hier_config_route_arena::{FibAction, RibNextHop, RibRoute, RouteProtocol};
use hier_config_topology::{DeviceSource, NetworkSnapshot};

fn make_bgp_route(prefix: Ipv4Prefix, nh: Ipv4Addr, router_id: Ipv4Addr) -> BgpRoute {
    BgpRoute {
        prefix: IpPrefix::V4(prefix),
        next_hop: IpAddr::V4(nh),
        is_ebgp: true,
        weight: 0,
        local_preference: 100,
        as_path: vec![65002],
        confed_as_path: Vec::new(),
        origin: BgpOrigin::Igp,
        med: 0,
        communities: BTreeSet::new(),
        tag: None,
        origin_router_id: router_id,
        peer_ip: IpAddr::V4(nh),
        locally_originated: false,
        aggregator: None,
        color: None,
        color2: None,
    }
}

fn dev_with_raw_config(name: &str, raw: &str, source_file: Option<&str>) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.set_hostname(name);
    let mut dev = NeutralDeviceConfig::from_neutral(cfg);
    dev.provenance = Some(Arc::new(SourceProvenance {
        source_file: source_file.map(ToOwned::to_owned),
        raw_config: Some(raw.to_string()),
        ..Default::default()
    }));
    dev
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn b90_citations_kinds_answer_value_and_bgp_rib_tiebreaks() {
    // 1. All CitationKind::as_str variants.
    let expected_kinds = [
        (CitationKind::Acl, "acl"),
        (CitationKind::ZonePolicy, "zone_policy"),
        (CitationKind::NatRule, "nat_rule"),
        (CitationKind::PbrPolicy, "pbr_policy"),
        (CitationKind::StaticRoute, "static_route"),
        (CitationKind::BgpNeighbor, "bgp_neighbor"),
        (CitationKind::BgpPolicy, "bgp_policy"),
        (CitationKind::OspfProcess, "ospf_process"),
        (CitationKind::IsisProcess, "isis_process"),
        (CitationKind::Interface, "interface"),
        (CitationKind::Vrf, "vrf"),
        (CitationKind::Generic, "generic"),
    ];
    for (kind, s) in expected_kinds {
        assert_eq!(kind.as_str(), s);
    }

    // 2. citation_to_answer_value with and without source_file.
    let cit_with_file =
        ConfigCitation::new("r1", Some("r1.cfg".to_string()), 10, 12, "ip route ...");
    let val_with_file = citation_to_answer_value(&cit_with_file);
    match val_with_file {
        AnswerValue::Map(m) => {
            assert_eq!(
                m.get("device"),
                Some(&AnswerValue::String("r1".to_string()))
            );
            assert_eq!(
                m.get("source_file"),
                Some(&AnswerValue::String("r1.cfg".to_string()))
            );
            assert_eq!(m.get("line_start"), Some(&AnswerValue::Int(10)));
            assert_eq!(m.get("line_end"), Some(&AnswerValue::Int(12)));
        }
        other => panic!("expected Map, got {other:?}"),
    }
    let cit_no_file = ConfigCitation::new("r1", None, 1, 1, "hostname r1");
    if let AnswerValue::Map(m) = citation_to_answer_value(&cit_no_file) {
        assert!(!m.contains_key("source_file"));
    }

    // 3. All BGP tie-breaker steps.
    let pfx: Ipv4Prefix = "198.51.100.0/24".parse().expect("prefix");
    let base = make_bgp_route(pfx, Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(2, 2, 2, 2));
    assert_eq!(compute_bgp_winning_reason(&base, &[]), "sole_candidate");
    assert_eq!(
        compute_bgp_winning_reason(&base, std::slice::from_ref(&base)),
        "sole_candidate"
    );

    let mut lose_weight = base.clone();
    lose_weight.weight = 100;
    assert_eq!(
        bgp_pair_tie_break_reason(&base, &lose_weight),
        (1, "weight")
    );

    let mut lose_lp = base.clone();
    lose_lp.local_preference = 50;
    assert_eq!(
        bgp_pair_tie_break_reason(&base, &lose_lp),
        (2, "local_pref")
    );

    let mut lose_aspath = base.clone();
    lose_aspath.as_path = vec![65002, 65003];
    assert_eq!(
        bgp_pair_tie_break_reason(&base, &lose_aspath),
        (4, "as_path_len")
    );

    let mut lose_origin = base.clone();
    lose_origin.origin = BgpOrigin::Incomplete;
    assert_eq!(
        bgp_pair_tie_break_reason(&base, &lose_origin),
        (5, "origin")
    );

    let mut lose_med = base.clone();
    lose_med.med = 50;
    assert_eq!(bgp_pair_tie_break_reason(&base, &lose_med), (6, "med"));

    let mut lose_ebgp = base.clone();
    lose_ebgp.is_ebgp = false;
    assert_eq!(
        bgp_pair_tie_break_reason(&base, &lose_ebgp),
        (7, "ebgp_over_ibgp")
    );

    let mut lose_rid = base.clone();
    lose_rid.origin_router_id = Ipv4Addr::new(3, 3, 3, 3);
    assert_eq!(
        bgp_pair_tie_break_reason(&base, &lose_rid),
        (9, "router_id")
    );

    // Equal on all compared attributes -> falls through to (8, "igp_metric").
    let mut lose_igp = base.clone();
    lose_igp.tag = Some(99);
    assert_eq!(
        bgp_pair_tie_break_reason(&base, &lose_igp),
        (8, "igp_metric")
    );

    // Closest runner-up wins (highest rank = router_id beats weight).
    assert_eq!(
        compute_bgp_winning_reason(&base, &[lose_weight, lose_med, lose_rid]),
        "router_id"
    );

    // 4. compute_rib_winning_reason across all RouteProtocol variants.
    let snap = NetworkSnapshot::new().with_device(
        "r1",
        NeutralDeviceConfig::from_neutral(NeutralConfig::new()),
    );
    let dp = Dataplane::from_snapshot(&snap);
    for (proto, expected) in [
        (RouteProtocol::Ebgp, "admin_distance"),
        (RouteProtocol::Ibgp, "admin_distance"),
        (RouteProtocol::EvpnType5, "admin_distance"),
        (RouteProtocol::Ospf, "igp_metric"),
        (RouteProtocol::OspfInterArea, "igp_metric"),
        (RouteProtocol::OspfE1, "igp_metric"),
        (RouteProtocol::OspfE2, "igp_metric"),
        (RouteProtocol::IsisL1, "igp_metric"),
        (RouteProtocol::IsisL2, "igp_metric"),
        (RouteProtocol::EigrpInternal, "igp_metric"),
        (RouteProtocol::EigrpExternal, "igp_metric"),
        (RouteProtocol::Rip, "igp_metric"),
        (RouteProtocol::Connected, "admin_distance"),
        (RouteProtocol::Static, "admin_distance"),
    ] {
        let rr = RibRoute {
            prefix: IpPrefix::V4(pfx),
            next_hop: RibNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            },
            protocol: proto,
            admin_distance: 20,
            metric: 10,
            tag: None,
        };
        assert_eq!(
            compute_rib_winning_reason(&rr, &dp, "r1", "default"),
            expected
        );
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn b90_citations_multivendor_stanza_resolution() {
    // 1. IOS / EOS / NX-OS / XR style config.
    let ios_cfg = "\
hostname edge1
!
vrf definition CORP
 rd 65001:100
!
ip access-list extended EDGE_IN
 remark allow https
 10 permit tcp 192.0.2.0 0.0.0.255 any eq 443
 20 deny ip any 198.51.100.0 0.0.0.255
 30 permit ip any any
!
access-list 101 permit tcp any any eq 22
access-list 101 deny ip any any
!
zone-pair security IN_TO_OUT source INSIDE destination OUTSIDE
 service-policy type inspect INSP_POL
!
ip nat inside source list 101 pool NAT_POOL overload
ip nat inside source static 192.0.2.10 203.0.113.10
!
route-map PBR_POLICY permit 10
 match ip address 101
 set ip next-hop 192.0.2.254
route-map PBR_POLICY permit 20
 set ip next-hop 198.51.100.254
!
policy-map type pbr XR_PBR
 class type traffic MATCH_WEB
  redirect ipv4 nexthop 192.0.2.254
!
ip prefix-list EXPORT_PFX seq 10 permit 198.51.100.0/24
!
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.252
 ip access-group EDGE_IN in
!
router ospf 10
 router-id 192.0.2.1
!
router isis CORE
 net 49.0001.1920.0002.0001.00
!
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 route-map EXPORT_PFX out
 neighbor 192.0.2.6
  remote-as 65003
  description nested peer
!
ip route 198.51.100.0 255.255.255.0 192.0.2.2
ip route 0.0.0.0 0.0.0.0 192.0.2.2
ipv6 route 2001:db8:1::/48 2001:db8::2
";

    assert!(
        resolve_stanza_in_text(
            "edge1",
            Some("edge1.cfg"),
            ios_cfg,
            CitationKind::Acl,
            "EDGE_IN",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::Acl,
            "EDGE_IN",
            Some("seq 20")
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::Acl,
            "EDGE_IN",
            Some("index 1")
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::Acl,
            "EDGE_IN",
            Some("deny ip")
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text("edge1", None, ios_cfg, CitationKind::Acl, "101", None).is_some()
    );
    assert!(
        resolve_stanza_in_text("edge1", None, ios_cfg, CitationKind::Acl, "101", Some("#2"))
            .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::Acl,
            "101",
            Some("eq 22")
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::ZonePolicy,
            "IN_TO_OUT",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::NatRule,
            "NAT_POOL",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::NatRule,
            "NONEXIST",
            Some("203.0.113.10")
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text("edge1", None, ios_cfg, CitationKind::NatRule, "", None).is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::PbrPolicy,
            "PBR_POLICY",
            Some("20")
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::PbrPolicy,
            "PBR_POLICY",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::PbrPolicy,
            "XR_PBR",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::BgpPolicy,
            "EXPORT_PFX",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::BgpNeighbor,
            "192.0.2.2",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::BgpNeighbor,
            "192.0.2.6",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::BgpNeighbor,
            "192.0.2.99",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::OspfProcess,
            "10",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::OspfProcess,
            "99",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::IsisProcess,
            "CORE",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::IsisProcess,
            "OTHER",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::Interface,
            "GigabitEthernet0/0",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text("edge1", None, ios_cfg, CitationKind::Vrf, "CORP", None).is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::StaticRoute,
            "198.51.100.0/24",
            Some("192.0.2.2")
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::StaticRoute,
            "0.0.0.0/0",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::StaticRoute,
            "2001:db8:1::/48",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "edge1",
            None,
            ios_cfg,
            CitationKind::Generic,
            "hostname",
            Some("edge1")
        )
        .is_some()
    );

    // 2. Junos hierarchical `{}` config.
    let junos_hier = "\
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 192.0.2.1/30;
            }
        }
    }
}
routing-instances {
    TENANT_A {
        instance-type vrf;
    }
}
firewall {
    filter EDGE_FILT {
        term ALLOW_WEB {
            from {
                protocol tcp;
            }
            then accept;
        }
        term DENY_REST {
            then discard;
        }
    }
}
security {
    policies {
        policy PERMIT_APP {
            match {
                source-address any;
            }
            then {
                permit;
            }
        }
    }
    nat {
        source {
            rule-set SRC_NAT {
                rule R1 {
                    then {
                        source-nat {
                            interface;
                        }
                    }
                }
            }
        }
    }
}
protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0;
        }
    }
    isis {
        interface ge-0/0/0.0;
    }
    bgp {
        group EXT {
            neighbor 192.0.2.2 {
                peer-as 65002;
            }
        }
    }
}
";
    assert!(
        resolve_stanza_in_text(
            "mx1",
            None,
            junos_hier,
            CitationKind::Acl,
            "EDGE_FILT",
            Some("DENY_REST")
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "mx1",
            None,
            junos_hier,
            CitationKind::Acl,
            "EDGE_FILT",
            Some("index 1")
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "mx1",
            None,
            junos_hier,
            CitationKind::Acl,
            "EDGE_FILT",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "mx1",
            None,
            junos_hier,
            CitationKind::ZonePolicy,
            "PERMIT_APP",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "mx1",
            None,
            junos_hier,
            CitationKind::NatRule,
            "SRC_NAT",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "mx1",
            None,
            junos_hier,
            CitationKind::Interface,
            "ge-0/0/0",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text("mx1", None, junos_hier, CitationKind::Vrf, "TENANT_A", None)
            .is_some()
    );
    assert!(
        resolve_stanza_in_text("mx1", None, junos_hier, CitationKind::OspfProcess, "", None)
            .is_some()
    );
    assert!(
        resolve_stanza_in_text("mx1", None, junos_hier, CitationKind::IsisProcess, "", None)
            .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "mx1",
            None,
            junos_hier,
            CitationKind::BgpNeighbor,
            "192.0.2.2",
            None
        )
        .is_some()
    );

    // 3. Junos `set` + PAN-OS `set rulebase` config.
    let set_cfg = "\
set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.5/30
set routing-instances CORP_RI instance-type vrf
set routing-instances CORP_RI routing-options static route 198.51.100.0/24 next-hop 192.0.2.6
set firewall family inet filter FBF_FILT term T1 then routing-instance CORP_RI
set security policies from-zone trust to-zone untrust policy ALLOW_OUT match source-address any
set rulebase security rules PAN_ALLOW from trust
set security nat source rule-set SNAT rule R_OUT match source-address 192.0.2.0/24
set policy-options policy-statement EXPORT_POL term 1 then accept
set protocols bgp group EBGP neighbor 192.0.2.6 peer-as 65003
set protocols ospf area 0.0.0.0 interface ge-0/0/1.0
set protocols isis interface ge-0/0/1.0
";
    assert!(
        resolve_stanza_in_text(
            "srx1",
            None,
            set_cfg,
            CitationKind::Interface,
            "ge-0/0/1",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text("srx1", None, set_cfg, CitationKind::Vrf, "CORP_RI", None).is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "srx1",
            None,
            set_cfg,
            CitationKind::StaticRoute,
            "198.51.100.0/24",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "srx1",
            None,
            set_cfg,
            CitationKind::PbrPolicy,
            "FBF_FILT",
            Some("T1")
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "srx1",
            None,
            set_cfg,
            CitationKind::ZonePolicy,
            "ALLOW_OUT",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "pan1",
            None,
            set_cfg,
            CitationKind::ZonePolicy,
            "PAN_ALLOW",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text("srx1", None, set_cfg, CitationKind::NatRule, "R_OUT", None)
            .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "srx1",
            None,
            set_cfg,
            CitationKind::BgpPolicy,
            "EXPORT_POL",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "srx1",
            None,
            set_cfg,
            CitationKind::BgpNeighbor,
            "192.0.2.6",
            None
        )
        .is_some()
    );

    // 4. FortiOS `config/edit/next/end` config.
    let fortios_cfg = "\
config system interface
    edit \"port1\"
        set ip 192.0.2.1 255.255.255.0
    next
end
config firewall policy
    edit 10
        set name \"BLOCK_TELNET\"
        set action deny
    next
end
config firewall vip
    edit \"WEB_VIP\"
        set extip 203.0.113.20
        set mappedip 192.0.2.20
    next
end
config router policy
    edit 1
        set dst 198.51.100.0/24
        set gateway 192.0.2.2
    next
end
config router route-map
    edit \"RM_OUT\"
    next
end
config router bgp
    set as 65001
    config neighbor
        edit \"192.0.2.2\"
            set remote-as 65002
        next
    end
end
config router static
    edit 1
        set dst 198.51.100.0 255.255.255.0
        set gateway 192.0.2.2
    next
end
";
    assert!(
        resolve_stanza_in_text(
            "fgt1",
            None,
            fortios_cfg,
            CitationKind::Interface,
            "port1",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "fgt1",
            None,
            fortios_cfg,
            CitationKind::ZonePolicy,
            "BLOCK_TELNET",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "fgt1",
            None,
            fortios_cfg,
            CitationKind::ZonePolicy,
            "10",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "fgt1",
            None,
            fortios_cfg,
            CitationKind::NatRule,
            "WEB_VIP",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "fgt1",
            None,
            fortios_cfg,
            CitationKind::PbrPolicy,
            "1",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "fgt1",
            None,
            fortios_cfg,
            CitationKind::BgpPolicy,
            "RM_OUT",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "fgt1",
            None,
            fortios_cfg,
            CitationKind::BgpNeighbor,
            "192.0.2.2",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "fgt1",
            None,
            fortios_cfg,
            CitationKind::StaticRoute,
            "198.51.100.0/24",
            None
        )
        .is_some()
    );
    assert!(
        resolve_stanza_in_text(
            "fgt1",
            None,
            fortios_cfg,
            CitationKind::ZonePolicy,
            "",
            None
        )
        .is_none()
    );
    assert!(
        resolve_stanza_in_text("fgt1", None, fortios_cfg, CitationKind::PbrPolicy, "", None)
            .is_none()
    );
    assert!(
        resolve_stanza_in_text("fgt1", None, fortios_cfg, CitationKind::BgpPolicy, "", None)
            .is_none()
    );
    assert!(
        resolve_stanza_in_text("fgt1", None, fortios_cfg, CitationKind::Interface, "", None)
            .is_none()
    );
    assert!(
        resolve_stanza_in_text("fgt1", None, fortios_cfg, CitationKind::Vrf, "", None).is_none()
    );
    assert!(
        resolve_stanza_in_text("fgt1", None, fortios_cfg, CitationKind::Generic, "", None)
            .is_none()
    );
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn b90_citations_trace_hops_route_resolution_and_disk_fallback() {
    let raw_cfg = "\
hostname r1
!
vrf definition VRF_B
 rd 65001:2
!
ip access-list extended IN_ACL
 10 permit tcp any any eq 443
 20 deny ip any any
!
zone-pair security ZP_MAIN source IN destination OUT
 service-policy type inspect POL1
!
ip nat inside source list 10 pool POOL1 overload
!
route-map PBR1 permit 10
 set ip next-hop 192.0.2.2
!
interface Ethernet1
 ip address 192.0.2.1 255.255.255.252
!
router ospf 1
 router-id 192.0.2.1
!
router isis CORE
 net 49.0001.1920.0002.0001.00
!
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
!
ip route 198.51.100.0 255.255.255.0 192.0.2.2
";

    let mut snap = NetworkSnapshot::new()
        .with_device("r1", dev_with_raw_config("r1", raw_cfg, Some("r1.cfg")));

    // Disk fallback via DeviceSource on r2.
    let tmp_path = std::env::temp_dir().join("hier_config_citations_cov_r2.cfg");
    std::fs::write(
        &tmp_path,
        "hostname r2\ninterface Ethernet1\n ip address 192.0.2.2 255.255.255.252\n",
    )
    .expect("write temp cfg");
    snap = snap.with_device(
        "r2",
        NeutralDeviceConfig::from_neutral(NeutralConfig::new()),
    );
    snap.set_device_source(
        "r2",
        DeviceSource::new(Platform::CiscoIos, tmp_path.display().to_string()),
    );
    let (file_r2, text_r2) = device_raw_source(&snap, "r2").expect("disk fallback");
    assert!(file_r2.is_some());
    assert!(text_r2.contains("hostname r2"));
    assert!(device_raw_source(&snap, "missing_dev").is_none());
    let _ = std::fs::remove_file(&tmp_path);

    // resolve_stanza_citation on r1.
    assert!(
        resolve_stanza_citation(&snap, "r1", CitationKind::Acl, "IN_ACL", Some("index 1"))
            .is_some()
    );

    // resolve_route_citation across protocols.
    let pfx = IpPrefix::V4("198.51.100.0/24".parse().expect("pfx"));
    let mk_route = |protocol, next_hop| RibRoute {
        prefix: pfx,
        next_hop,
        protocol,
        admin_distance: 1,
        metric: 0,
        tag: None,
    };
    let ip_nh = RibNextHop::Ip {
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
    };
    assert!(
        resolve_route_citation(
            &snap,
            "r1",
            pfx,
            &mk_route(RouteProtocol::Static, ip_nh.clone())
        )
        .is_some()
    );
    assert!(
        resolve_route_citation(
            &snap,
            "r1",
            pfx,
            &mk_route(RouteProtocol::Ebgp, ip_nh.clone())
        )
        .is_some()
    );
    assert!(
        resolve_route_citation(
            &snap,
            "r1",
            pfx,
            &mk_route(RouteProtocol::Ibgp, RibNextHop::Discard)
        )
        .is_some()
    );
    assert!(
        resolve_route_citation(
            &snap,
            "r1",
            pfx,
            &mk_route(RouteProtocol::Ospf, ip_nh.clone())
        )
        .is_some()
    );
    assert!(
        resolve_route_citation(
            &snap,
            "r1",
            pfx,
            &mk_route(RouteProtocol::IsisL2, ip_nh.clone())
        )
        .is_some()
    );
    assert!(
        resolve_route_citation(
            &snap,
            "r1",
            pfx,
            &mk_route(
                RouteProtocol::Connected,
                RibNextHop::Connected {
                    interface: "Ethernet1".to_string()
                }
            )
        )
        .is_some()
    );
    assert!(
        resolve_route_citation(
            &snap,
            "r1",
            pfx,
            &mk_route(RouteProtocol::Connected, RibNextHop::Discard)
        )
        .is_none()
    );
    assert!(
        resolve_route_citation(&snap, "r1", pfx, &mk_route(RouteProtocol::Rip, ip_nh)).is_none()
    );

    // citations_for_trace & citations_for_trace_hop across ACL, ZonePolicy, NAT, PBR, Routed/NextVrf.
    let hop = TraceHop {
        node: "r1".to_string(),
        vrf: "default".to_string(),
        steps: vec![
            TraceHopStep::PermittedByIngressAcl {
                acl_name: "IN_ACL".to_string(),
                matched_line: Some(0),
            },
            TraceHopStep::DeniedByEgressAcl {
                acl_name: "IN_ACL".to_string(),
                matched_line: Some(1),
            },
            TraceHopStep::PermittedByZonePolicy {
                src_zone: "IN".to_string(),
                dst_zone: "OUT".to_string(),
                rule_name: Some("ZP_MAIN".to_string()),
                matched_session: false,
            },
            TraceHopStep::Transformed {
                rule_name: "POOL1".to_string(),
                direction: NatDirection::Source,
                original_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                translated_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            },
            TraceHopStep::PbrMatched {
                policy_name: "PBR1".to_string(),
                sequence: Some(10),
                entry_name: None,
                action: PbrRuleActionKind::NextHop,
                selected_next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
                target: None,
                failover: false,
                fell_back_to_fib: false,
            },
            TraceHopStep::Routed {
                vrf: "default".to_string(),
                action: FibAction::NextVrf("VRF_B".to_string()),
            },
        ],
    };
    let hop_cits = citations_for_trace_hop(&snap, None, &hop, None);
    assert!(
        hop_cits.len() >= 5,
        "expected >= 5 citations, got {}",
        hop_cits.len()
    );

    let trace = Trace {
        disposition: FlowDisposition::Accepted,
        hops: vec![hop.clone(), hop],
    };
    let trace_cits = citations_for_trace(&snap, None, &trace, None);
    assert_eq!(
        trace_cits.len(),
        hop_cits.len(),
        "trace citations must deduplicate"
    );
}
