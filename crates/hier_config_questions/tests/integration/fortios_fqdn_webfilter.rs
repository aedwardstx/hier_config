//! End-to-end tests for FortiOS FQDN / wildcard-FQDN address objects,
//! Internet Service Database (ISDB) selectors, offline `NetworkSnapshot`
//! runtime resolution tables, `UnknownsLedger` epistemic downgrades, and
//! L7 webfilter URL-filter evaluation.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix, L7FlowContext,
    PortRange as HsPortRange, StartLocation, TcpFlags, TracerouteEngine,
};
use hier_config_ir::{IpPrefix, IpProtocol, PortRange, RenderMode};
use hier_config_questions::{
    EpistemicVerdict, FilterLineReachabilityQuestion, HeaderConstraint, ReachabilityQuestion,
    UnknownsLedger,
};
use hier_config_topology::{IsdbServiceEndpoint, NetworkSnapshot};

fn lower_fortios(text: &str) -> hier_config_ir::NeutralDeviceConfig {
    let tree = Tree::from_str(Platform::FortinetFortios, text).expect("parse FortiOS config");
    lower_tree(&tree).expect("lower FortiOS config")
}

const FORTIOS_FQDN_ISDB_WEBFILTER_CFG: &str = "\
config system global
    set hostname \"fgt-edge\"
end
config system interface
    edit \"port1\"
        set ip 10.0.1.1 255.255.255.0
    next
    edit \"port2\"
        set ip 198.51.100.1 255.255.255.0
    next
end
config system zone
    edit \"LAN\"
        set interface \"port1\"
    next
    edit \"WAN\"
        set interface \"port2\"
    next
end
config firewall address
    edit \"api-host\"
        set type fqdn
        set fqdn \"api.example.com\"
    next
end
config firewall wildcard-fqdn custom
    edit \"partner-cdn\"
        set wildcard-fqdn \"*.cdn.example.org\"
    next
end
config webfilter urlfilter
    edit 1
        set name \"corp-urls\"
        config entries
            edit 1
                set url \"*.blocked.example.com\"
                set type wildcard
                set action block
            next
            edit 2
                set url \"api.example.com/v1\"
                set type simple
                set action allow
            next
        end
    next
end
config webfilter profile
    edit \"corp-web\"
        config web
            set urlfilter-table 1
        end
    next
end
config firewall policy
    edit 1
        set name \"allow-api-fqdn\"
        set srcintf \"LAN\"
        set dstintf \"WAN\"
        set srcaddr \"all\"
        set dstaddr \"api-host\"
        set service \"HTTPS\"
        set webfilter-profile \"corp-web\"
        set action accept
    next
    edit 2
        set name \"allow-m365-isdb\"
        set srcintf \"LAN\"
        set dstintf \"WAN\"
        set srcaddr \"all\"
        set dstaddr \"all\"
        set internet-service enable
        set internet-service-name \"Microsoft-Office365\"
        set action accept
    next
    edit 3
        set name \"allow-partner-wildcard\"
        set srcintf \"LAN\"
        set dstintf \"WAN\"
        set srcaddr \"all\"
        set dstaddr \"partner-cdn\"
        set service \"HTTPS\"
        set action accept
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 198.51.100.254
        set device \"port2\"
    next
end
";

#[test]
fn fortios_fqdn_isdb_and_webfilter_lower_and_round_trip() {
    let dev = lower_fortios(FORTIOS_FQDN_ISDB_WEBFILTER_CFG);

    // 1. FQDN and wildcard-FQDN preserved in NetworkObjectGroup
    let api = dev
        .neutral
        .security
        .as_deref()
        .unwrap()
        .network_object_groups
        .get("api-host")
        .expect("api-host group");
    assert_eq!(api.fqdns, vec!["api.example.com".to_string()]);

    let cdn = dev
        .neutral
        .security
        .as_deref()
        .unwrap()
        .network_object_groups
        .get("partner-cdn")
        .expect("partner-cdn group");
    assert_eq!(cdn.fqdns, vec!["*.cdn.example.org".to_string()]);

    // 2. ISDB and webfilter-profile preserved on ZonePolicyRule
    assert_eq!(dev.neutral.zone_policies().len(), 3);
    assert_eq!(
        dev.neutral.zone_policies()[0].webfilter_profile.as_deref(),
        Some("corp-web")
    );
    assert!(
        dev.neutral.zone_policies()[1]
            .internet_services
            .contains("Microsoft-Office365")
    );

    // 3. Webfilter profile and URL entries preserved on NeutralConfig
    let wf = dev
        .neutral
        .security
        .as_deref()
        .unwrap()
        .webfilter_profiles
        .get("corp-web")
        .expect("corp-web profile");
    assert_eq!(wf.url_filter_id, Some(1));
    assert_eq!(wf.entries.len(), 2);

    // 4. Lossless bidirectional round-trip
    let rendered = render_tree(&dev, Platform::FortinetFortios, RenderMode::Strict)
        .expect("render FortiOS config");
    let rendered_text = rendered.tree.lines(rendered.tree.root, false).join("\n");
    assert!(rendered_text.contains("set type fqdn"));
    assert!(rendered_text.contains("set fqdn \"api.example.com\""));
    assert!(rendered_text.contains("config firewall wildcard-fqdn custom"));
    assert!(rendered_text.contains("set wildcard-fqdn \"*.cdn.example.org\""));
    assert!(rendered_text.contains("set internet-service-name \"Microsoft-Office365\""));
    assert!(rendered_text.contains("set webfilter-profile \"corp-web\""));
    assert!(rendered_text.contains("config webfilter urlfilter"));
    assert!(rendered_text.contains("config webfilter profile"));

    let re_lowered = lower_fortios(&rendered_text);
    assert_eq!(
        re_lowered
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups
            .get("api-host")
            .expect("api-host")
            .fqdns,
        vec!["api.example.com".to_string()]
    );
    assert_eq!(
        re_lowered
            .neutral
            .security
            .as_deref()
            .unwrap()
            .webfilter_profiles
            .get("corp-web")
            .expect("corp-web")
            .entries
            .len(),
        2
    );
}

#[test]
fn unresolved_fqdn_isdb_and_webfilter_downgrade_unknowns_ledger_until_resolved() {
    let dev = lower_fortios(FORTIOS_FQDN_ISDB_WEBFILTER_CFG);

    // Without runtime resolutions: UnknownsLedger flags unresolved_fqdn, unresolved_isdb, l7_webfilter_profile
    let unresolved_snap = NetworkSnapshot::new().with_device("fgt-edge", dev.clone());
    let ledger_before = UnknownsLedger::for_snapshot(&unresolved_snap);
    assert_eq!(ledger_before.verdict, EpistemicVerdict::Conditional);
    assert!(
        ledger_before
            .entries
            .iter()
            .any(
                |e| e.lineage.first().map(String::as_str) == Some("unresolved_fqdn")
                    && e.lineage.last().map(String::as_str) == Some("api.example.com")
            )
    );
    assert!(
        ledger_before
            .entries
            .iter()
            .any(
                |e| e.lineage.first().map(String::as_str) == Some("unresolved_isdb")
                    && e.lineage.last().map(String::as_str) == Some("Microsoft-Office365")
            )
    );
    assert!(
        ledger_before
            .entries
            .iter()
            .any(
                |e| e.lineage.first().map(String::as_str) == Some("l7_webfilter_profile")
                    && e.lineage.last().map(String::as_str) == Some("corp-web")
            )
    );

    // Supply offline runtime resolutions for both FQDNs and ISDB:
    let resolved_snap = NetworkSnapshot::new()
        .with_device("fgt-edge", dev)
        .with_fqdn_resolution(
            "api.example.com",
            vec!["203.0.113.10/32".parse::<IpPrefix>().expect("prefix")],
        )
        .with_fqdn_resolution(
            "*.cdn.example.org",
            vec!["203.0.113.128/25".parse::<IpPrefix>().expect("prefix")],
        )
        .with_isdb_resolution(
            "Microsoft-Office365",
            vec![IsdbServiceEndpoint::new(
                "192.0.2.0/24".parse::<IpPrefix>().expect("prefix"),
                IpProtocol::Tcp,
                Some(PortRange::single(443)),
            )],
        );

    let ledger_after = UnknownsLedger::for_snapshot(&resolved_snap);
    assert!(
        !ledger_after
            .entries
            .iter()
            .any(|e| e.lineage.first().map(String::as_str) == Some("unresolved_fqdn")),
        "resolved FQDNs must not appear as unresolved"
    );
    assert!(
        !ledger_after
            .entries
            .iter()
            .any(|e| e.lineage.first().map(String::as_str) == Some("unresolved_isdb")),
        "resolved ISDB services must not appear as unresolved"
    );
    // L7 webfilter profile still keeps L3/L4-only verdicts Conditional
    assert_eq!(ledger_after.verdict, EpistemicVerdict::Conditional);
    assert!(
        ledger_after
            .entries
            .iter()
            .any(|e| e.lineage.first().map(String::as_str) == Some("l7_webfilter_profile"))
    );
}

#[test]
fn resolved_fqdn_isdb_and_l7_webfilter_drive_traceroute_reachability_and_line_reachability() {
    let dev = lower_fortios(FORTIOS_FQDN_ISDB_WEBFILTER_CFG);

    let snap = NetworkSnapshot::new()
        .with_device("fgt-edge", dev)
        .with_fqdn_resolution(
            "api.example.com",
            vec!["203.0.113.10/32".parse::<IpPrefix>().expect("prefix")],
        )
        .with_fqdn_resolution(
            "*.cdn.example.org",
            vec!["203.0.113.128/25".parse::<IpPrefix>().expect("prefix")],
        )
        .with_isdb_resolution(
            "Microsoft-Office365",
            vec![IsdbServiceEndpoint::new(
                "192.0.2.0/24".parse::<IpPrefix>().expect("prefix"),
                IpProtocol::Tcp,
                Some(PortRange::single(443)),
            )],
        );

    let dp = Dataplane::from_snapshot(&snap);
    let start = StartLocation::interface("fgt-edge", "port1");

    // 1. Concrete traceroute to resolved FQDN IP (203.0.113.10:443)
    let api_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 50)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        ip_protocol: 6,
        src_port: 54321,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    let traces_l3 = TracerouteEngine::new(&dp).trace(&start, api_flow);
    assert_eq!(traces_l3.len(), 1);
    assert_eq!(
        traces_l3[0].disposition,
        FlowDisposition::NeighborUnreachable
    );

    // 2. L7 webfilter allow vs block on the same L3/L4 flow
    let allowed_l7 = L7FlowContext::with_url("api.example.com/v1/items");
    let traces_allowed = TracerouteEngine::new(&dp)
        .with_l7_context(&allowed_l7)
        .trace(&start, api_flow);
    assert_eq!(
        traces_allowed[0].disposition,
        FlowDisposition::NeighborUnreachable
    );

    let blocked_l7 = L7FlowContext::with_host("evil.blocked.example.com");
    let traces_blocked = TracerouteEngine::new(&dp)
        .with_l7_context(&blocked_l7)
        .trace(&start, api_flow);
    assert_eq!(traces_blocked[0].disposition, FlowDisposition::DeniedOut);

    // 3. Concrete traceroute to resolved ISDB service (192.0.2.5:443 permitted, :80 denied)
    let isdb_https = Flow {
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)),
        dst_port: 443,
        ..api_flow
    };
    let isdb_http = Flow {
        dst_port: 80,
        ..isdb_https
    };
    assert_eq!(
        TracerouteEngine::new(&dp).trace(&start, isdb_https)[0].disposition,
        FlowDisposition::NeighborUnreachable
    );
    assert_eq!(
        TracerouteEngine::new(&dp).trace(&start, isdb_http)[0].disposition,
        FlowDisposition::DeniedOut
    );

    // 4. FilterLineReachabilityQuestion sees all 3 rules as reachable (0 shadowed/unmatchable)
    let flr = FilterLineReachabilityQuestion::new()
        .execute(&snap)
        .expect("filter line reachability");
    assert_eq!(
        flr.len(),
        0,
        "resolved FQDN and ISDB rules should not be reported as unmatchable: {flr:?}"
    );

    // 5. Symbolic ReachabilityQuestion can find a flow to the resolved FQDN prefix
    let reach = ReachabilityQuestion::new()
        .with_start_location(start)
        .with_headers(
            HeaderConstraint::ipv4()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32).expect("pfx"))
                .with_dst_port(HsPortRange::single(443)),
        )
        .execute(&dp)
        .expect("symbolic reachability");
    assert!(
        !reach.is_empty(),
        "symbolic reachability should find a witness flow to resolved FQDN IP"
    );
}
