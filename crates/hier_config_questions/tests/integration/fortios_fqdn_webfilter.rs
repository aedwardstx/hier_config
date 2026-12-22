//! End-to-end tests for `FortiOS` FQDN / wildcard-FQDN address objects,
//! Internet Service Database (ISDB) selectors, offline `NetworkSnapshot`
//! runtime resolution tables, `UnknownsLedger` epistemic downgrades, and
//! L7 webfilter URL-filter evaluation.

use std::net::Ipv4Addr;

use crate::common::{hs_v4, parse_device, tcp_syn_flow};
use hier_config_codecs::render_tree;
use hier_config_core::Platform;
use hier_config_dataplane::{Dataplane, FlowDisposition, StartLocation, TracerouteEngine};
use hier_config_forwarding::L7FlowContext;
use hier_config_ir::{IpPrefix, IpProtocol, PortRange, RenderMode};
use hier_config_questions_core::{
    EpistemicVerdict, FilterLineReachabilityQuestion, HeaderConstraint, ReachabilityQuestion,
    UnknownsLedger,
};
use hier_config_symbolic::{Flow, PortRange as HsPortRange};
use hier_config_topology::{IsdbServiceEndpoint, NetworkSnapshot};

fn lower_fortios(text: &str) -> hier_config_ir::NeutralDeviceConfig {
    parse_device(Platform::FortinetFortios, text)
}

fn resolved_fortios_snap(dev: hier_config_ir::NeutralDeviceConfig) -> NetworkSnapshot {
    NetworkSnapshot::new()
        .with_device("fgt-edge", dev)
        .with_fqdn_resolution(
            "api.example.com",
            vec!["203.0.113.10/32".parse().expect("p")],
        )
        .with_fqdn_resolution(
            "*.cdn.example.org",
            vec!["203.0.113.128/25".parse().expect("p")],
        )
        .with_isdb_resolution(
            "Microsoft-Office365",
            vec![IsdbServiceEndpoint::new(
                "192.0.2.0/24".parse::<IpPrefix>().expect("p"),
                IpProtocol::Tcp,
                Some(PortRange::single(443)),
            )],
        )
}

fn has_ledger_entry(ledger: &UnknownsLedger, first: &str, last: Option<&str>) -> bool {
    ledger.entries.iter().any(|e| {
        e.lineage.first().map(String::as_str) == Some(first)
            && last.is_none_or(|l| e.lineage.last().map(String::as_str) == Some(l))
    })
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
    let sec = dev.neutral.security.as_deref().unwrap();
    assert_eq!(
        sec.network_object_groups["api-host"].fqdns,
        vec!["api.example.com"]
    );
    assert_eq!(
        sec.network_object_groups["partner-cdn"].fqdns,
        vec!["*.cdn.example.org"]
    );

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
    let wf = &sec.webfilter_profiles["corp-web"];
    assert_eq!(wf.url_filter_id, Some(1));
    assert_eq!(wf.entries.len(), 2);

    // 4. Lossless bidirectional round-trip
    let rendered =
        render_tree(&dev, Platform::FortinetFortios, RenderMode::Strict).expect("render");
    let rendered_text = rendered.tree.lines(rendered.tree.root, false).join("\n");
    for needle in [
        "set type fqdn",
        "set fqdn \"api.example.com\"",
        "config firewall wildcard-fqdn custom",
        "set wildcard-fqdn \"*.cdn.example.org\"",
        "set internet-service-name \"Microsoft-Office365\"",
        "set webfilter-profile \"corp-web\"",
        "config webfilter urlfilter",
        "config webfilter profile",
    ] {
        assert!(rendered_text.contains(needle), "missing {needle}");
    }

    let re = lower_fortios(&rendered_text);
    let re_sec = re.neutral.security.as_deref().unwrap();
    assert_eq!(
        re_sec.network_object_groups["api-host"].fqdns,
        vec!["api.example.com"]
    );
    assert_eq!(re_sec.webfilter_profiles["corp-web"].entries.len(), 2);
}

#[test]
fn unresolved_fqdn_isdb_and_webfilter_downgrade_unknowns_ledger_until_resolved() {
    let dev = lower_fortios(FORTIOS_FQDN_ISDB_WEBFILTER_CFG);

    // Without runtime resolutions: UnknownsLedger flags unresolved_fqdn, unresolved_isdb, l7_webfilter_profile
    let unresolved_snap = NetworkSnapshot::new().with_device("fgt-edge", dev.clone());
    let ledger_before = UnknownsLedger::for_snapshot(&unresolved_snap);
    assert_eq!(ledger_before.verdict, EpistemicVerdict::Conditional);
    for (kind, tail) in [
        ("unresolved_fqdn", "api.example.com"),
        ("unresolved_isdb", "Microsoft-Office365"),
        ("l7_webfilter_profile", "corp-web"),
    ] {
        assert!(has_ledger_entry(&ledger_before, kind, Some(tail)));
    }

    // Supply offline runtime resolutions for both FQDNs and ISDB:
    let ledger_after = UnknownsLedger::for_snapshot(&resolved_fortios_snap(dev));
    assert!(!has_ledger_entry(&ledger_after, "unresolved_fqdn", None));
    assert!(!has_ledger_entry(&ledger_after, "unresolved_isdb", None));
    // L7 webfilter profile still keeps L3/L4-only verdicts Conditional
    assert_eq!(ledger_after.verdict, EpistemicVerdict::Conditional);
    assert!(has_ledger_entry(
        &ledger_after,
        "l7_webfilter_profile",
        None
    ));
}

#[test]
fn resolved_fqdn_isdb_and_l7_webfilter_drive_traceroute_reachability_and_line_reachability() {
    let snap = resolved_fortios_snap(lower_fortios(FORTIOS_FQDN_ISDB_WEBFILTER_CFG));
    let dp = Dataplane::from_snapshot(&snap);
    let start = StartLocation::interface("fgt-edge", "port1");

    // 1. Concrete traceroute to resolved FQDN IP (203.0.113.10:443) + L7 allow/block
    let api_flow = tcp_syn_flow(
        Ipv4Addr::new(10, 0, 1, 50),
        Ipv4Addr::new(203, 0, 113, 10),
        54321,
        443,
    );
    let traces_l3 = TracerouteEngine::new(&dp).trace(&start, api_flow);
    assert_eq!(traces_l3.len(), 1);
    assert_eq!(
        traces_l3[0].disposition,
        FlowDisposition::NeighborUnreachable
    );

    let allowed_l7 = L7FlowContext::with_url("api.example.com/v1/items");
    assert_eq!(
        TracerouteEngine::new(&dp)
            .with_l7_context(&allowed_l7)
            .trace(&start, api_flow)[0]
            .disposition,
        FlowDisposition::NeighborUnreachable
    );
    let blocked_l7 = L7FlowContext::with_host("evil.blocked.example.com");
    assert_eq!(
        TracerouteEngine::new(&dp)
            .with_l7_context(&blocked_l7)
            .trace(&start, api_flow)[0]
            .disposition,
        FlowDisposition::DeniedOut
    );

    // 3. Concrete traceroute to resolved ISDB service (192.0.2.5:443 permitted, :80 denied)
    let isdb_https = Flow {
        dst_ip: Ipv4Addr::new(192, 0, 2, 5).into(),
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
        .expect("flr");
    assert_eq!(flr.len(), 0, "{flr:?}");

    // 5. Symbolic ReachabilityQuestion can find a flow to the resolved FQDN prefix
    let reach = ReachabilityQuestion::new()
        .with_start_location(start)
        .with_headers(
            HeaderConstraint::ipv4()
                .with_dst_ipv4(hs_v4(203, 0, 113, 10, 32))
                .with_dst_port(HsPortRange::single(443)),
        )
        .execute(&dp)
        .expect("symbolic reachability");
    assert!(!reach.is_empty());
}
