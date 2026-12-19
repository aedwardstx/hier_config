//! Integration tests for Security Zones, Stateful Firewall Sessions,
//! Symbolic Zone Policy BDD Compilation, and `FortiOS` / Cisco IOS ZBFW / Junos SRX
//! lossless round-trips.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_dataplane::{
    BddArena, Dataplane, FirewallSessionTable, Flow, FlowDisposition, StartLocation,
    SymbolicReachabilityEngine, TcpFlags, TraceHopStep, TracerouteEngine, build_return_flow,
    compile_zone_policy_to_bdds,
};
use hier_config_ir::{
    AclAction, FirewallSessionConfig, IpProtocol, NeutralConfig, NeutralDeviceConfig, PortRange,
    ZonePolicyRule,
};
use hier_config_topology::NetworkSnapshot;

use crate::common::{
    add_zones, assert_empty_residual, assert_neutral_roundtrip, assert_trace_disp,
    assert_witnesses_reproduce, bdd_dst_v4, bdd_src_v4, flow_with, from_model, fw_two_hosts,
    host_v4, icmp_flow_v4 as icmp_echo, ip_pfx, make_iface, model_with_ifaces, parse_device,
    render_platform, tcp_flow_v4 as tcp_flow, v4a, v6_addr,
};

fn build_firewall_snapshot(fw_model: NeutralConfig) -> NetworkSnapshot {
    NetworkSnapshot::new()
        .with_device("fw", from_model(fw_model))
        .with_host(host_v4("client", "192.0.2.10/24", v4a(192, 0, 2, 1)))
        .with_host(host_v4("server", "198.51.100.10/24", v4a(198, 51, 100, 1)))
}

fn fw_dp(fw_model: NeutralConfig) -> Dataplane {
    fw_two_hosts(
        "fw",
        fw_model,
        "192.0.2.10/24",
        "192.0.2.1",
        "198.51.100.10/24",
        "198.51.100.1",
    )
}

fn base_two_zone_fw_model() -> NeutralConfig {
    let mut fw = model_with_ifaces(
        "fw1",
        &[("port1", "192.0.2.1/24"), ("port2", "198.51.100.1/24")],
    );
    add_zones(&mut fw, &[("trust", "port1"), ("untrust", "port2")]);
    // One-way stateful policy: trust -> untrust HTTPS only. No reverse policy!
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-https-out", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_src_prefix(ip_pfx("192.0.2.0/24"))
            .with_dst_prefix(ip_pfx("198.51.100.0/24"))
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(443))
            .with_stateful(true)
            .with_log(true),
    ));
    fw
}

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);

fn assert_bidir_accepted(
    dp: &Dataplane,
    flow: Flow,
) -> Vec<hier_config_dataplane::BidirectionalTraceResult> {
    let bidir = TracerouteEngine::new(dp)
        .trace_bidirectional(&StartLocation::node_vrf("client", "default"), flow);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        bidir[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted
    );
    bidir
}

fn zone_count(ir: &NeutralDeviceConfig) -> usize {
    ir.neutral
        .security_zones()
        .map_or(0, std::collections::BTreeMap::len)
}

fn roundtrip_fw(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let ir = parse_device(platform, raw);
    assert_empty_residual(&ir, &format!("{platform:?}"));
    assert_neutral_roundtrip(&ir, platform);
    ir
}

#[test]
fn stateful_zone_permit_allows_return_flow_and_blocks_unsolicited_reverse() {
    let dp = fw_dp(base_two_zone_fw_model());
    let engine = TracerouteEngine::new(&dp);

    let https_flow = tcp_flow(CLIENT_IP, SERVER_IP, 51500, 443);

    // 1. Bidirectional trace: forward HTTPS permitted -> creates session -> return succeeds!
    let bidir = assert_bidir_accepted(&dp, https_flow);
    assert_eq!(bidir.len(), 1);
    assert_eq!(bidir[0].sessions.len(), 1);
    assert_eq!(bidir[0].sessions.entries()[0].rule_name, "allow-https-out");
    assert_eq!(bidir[0].reverse_traces.len(), 1);

    let fw_rev_hop = bidir[0].reverse_traces[0]
        .hops
        .iter()
        .find(|h| h.node == "fw")
        .expect("fw hop on return path");
    assert!(fw_rev_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::PermittedByZonePolicy {
            src_zone,
            dst_zone,
            matched_session: true,
            ..
        } if src_zone == "untrust" && dst_zone == "trust"
    )));

    // 2. Unsolicited reverse traffic (no forward session) is denied by zone policy!
    let rev_only = engine.trace(
        &StartLocation::node_vrf("server", "default"),
        build_return_flow(https_flow),
    );
    assert_eq!(rev_only.len(), 1);
    assert_eq!(rev_only[0].disposition, FlowDisposition::DeniedOut);
    let fw_deny_hop = rev_only[0]
        .hops
        .iter()
        .find(|h| h.node == "fw")
        .expect("fw hop");
    assert!(fw_deny_hop.steps.iter().any(|s| matches!(
        s,
        TraceHopStep::DeniedByZonePolicy {
            src_zone,
            dst_zone,
            rule_name: None,
        } if src_zone == "untrust" && dst_zone == "trust"
    )));

    // 3. Disallowed port from trust -> untrust (TCP/22) is denied by implicit inter-zone deny.
    assert_trace_disp(
        &dp,
        "client",
        tcp_flow(CLIENT_IP, SERVER_IP, 51501, 22),
        FlowDisposition::DeniedOut,
    );
}

#[test]
fn stateless_rule_and_disabled_session_config_block_return_flows() {
    let flow = tcp_flow(CLIENT_IP, SERVER_IP, 40000, 443);

    // Case A: rule has stateful = false -> forward succeeds, return denied.
    let mut fw_stateless = base_two_zone_fw_model();
    Arc::make_mut(&mut fw_stateless.security_mut().zone_policies[0]).stateful = false;
    // Case B: device has firewall_sessions.match_return_flows = false -> return denied.
    let mut fw_no_ret = base_two_zone_fw_model();
    fw_no_ret.security_mut().firewall_sessions = FirewallSessionConfig {
        enabled: true,
        match_return_flows: false,
        ..Default::default()
    };

    for (fw_model, expected_sessions) in [(fw_stateless, 0usize), (fw_no_ret, 1)] {
        let dp = fw_dp(fw_model);
        let bidir = TracerouteEngine::new(&dp)
            .trace_bidirectional(&StartLocation::node_vrf("client", "default"), flow);
        assert_eq!(
            bidir[0].forward_trace.disposition,
            FlowDisposition::Accepted
        );
        assert_eq!(bidir[0].sessions.len(), expected_sessions);
        assert_eq!(
            bidir[0].reverse_traces[0].disposition,
            FlowDisposition::DeniedOut
        );
    }
}

#[test]
fn intra_zone_action_and_symbolic_zone_policy_bdd_parity() {
    let mut fw = base_two_zone_fw_model();
    fw.interfaces.insert(
        "port3".to_string(),
        make_iface("port3", &["203.0.113.1/24"]),
    );
    let trust_zone = fw
        .security_mut()
        .security_zones
        .get_mut("trust")
        .expect("trust zone");
    trust_zone.interfaces.insert("port3".to_string());
    trust_zone.intra_zone_action = AclAction::Deny;

    let peer_trust = host_v4(
        "peer_trust",
        "203.0.113.10/24",
        Ipv4Addr::new(203, 0, 113, 1),
    );
    let dp = Dataplane::from_snapshot(&build_firewall_snapshot(fw).with_host(peer_trust));
    let trace_engine = TracerouteEngine::new(&dp);
    let sym_engine = SymbolicReachabilityEngine::new(&dp);
    let mut arena = BddArena::new();
    let client = StartLocation::node_vrf("client", "default");

    // Intra-zone traffic denied because trust.intra_zone_action == Deny.
    let intra = icmp_echo(Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(203, 0, 113, 10));
    assert_eq!(
        trace_engine.trace(&client, intra)[0].disposition,
        FlowDisposition::DeniedOut
    );

    // Symbolic reachability from client to server subnet (198.51.100.10/32):
    let src_bdd = bdd_src_v4(&mut arena, "192.0.2.10/32");
    let dst_bdd = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let query = arena.and(src_bdd, dst_bdd).expect("and");
    let reach = sym_engine
        .reachability(&mut arena, &client, query)
        .expect("reachability");

    let accepted_witness = reach
        .witness_for(&arena, FlowDisposition::Accepted)
        .expect("accepted witness");
    assert_eq!(accepted_witness.ip_protocol, 6);
    assert_eq!(accepted_witness.dst_port, 443);

    assert_witnesses_reproduce(&dp, &client, &arena, &reach);
}

#[test]
fn fortios_multi_zone_firewall_roundtrip_and_stateful_trace() {
    let raw = "config system global\n    set hostname \"fgt-edge\"\nend\n\
        config system interface\n    edit \"port1\"\n        set ip 192.0.2.1 255.255.255.0\n    next\n    edit \"port2\"\n        set ip 198.51.100.1 255.255.255.0\n    next\nend\n\
        config system zone\n    edit \"trust\"\n        set interface \"port1\"\n    next\n    edit \"untrust\"\n        set interface \"port2\"\n    next\nend\n\
        config firewall policy\n    edit 1\n        set name \"allow-https\"\n        set srcintf \"trust\"\n        set dstintf \"untrust\"\n        set srcaddr \"192.0.2.0/24\"\n        set dstaddr \"198.51.100.0/24\"\n        set service \"HTTPS\"\n        set action accept\n        set logtraffic all\n    next\nend\n";
    let ir = roundtrip_fw(Platform::FortinetFortios, raw);
    assert_eq!(zone_count(&ir), 2);
    assert_eq!(ir.neutral.zone_policies().len(), 1);
    assert_eq!(ir.neutral.zone_policies()[0].name, "allow-https");
    assert!(ir.neutral.zone_policies()[0].applications.contains("HTTPS"));

    let dp = fw_dp(ir.neutral);
    assert_bidir_accepted(&dp, tcp_flow(CLIENT_IP, SERVER_IP, 52000, 443));
}

#[test]
fn cisco_ios_zbfw_roundtrip_and_stateful_trace() {
    let raw = "hostname ios-fw\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n zone-member security trust\n\
        interface GigabitEthernet0/1\n ip address 198.51.100.1 255.255.255.0\n zone-member security untrust\n\
        zone security trust\nzone security untrust\nclass-map type inspect match-any allow-web-class\n match protocol https\n\
        policy-map type inspect allow-web-pmap\n class type inspect allow-web-class\n  inspect\n\
        zone-pair security allow-web source trust destination untrust\n service-policy type inspect allow-web-pmap\n";
    let ir = roundtrip_fw(Platform::CiscoIos, raw);
    assert_eq!(zone_count(&ir), 2);
    assert!(
        ir.neutral.security_zones().expect("zones")["trust"]
            .interfaces
            .contains("GigabitEthernet0/0")
    );
    assert_eq!(ir.neutral.zone_policies().len(), 1);
    assert_eq!(ir.neutral.zone_policies()[0].name, "allow-web");
    assert!(ir.neutral.zone_policies()[0].stateful);

    let dp = fw_dp(ir.neutral);
    let flow = tcp_flow(CLIENT_IP, SERVER_IP, 53000, 443);
    let mut sessions = FirewallSessionTable::new();
    let engine = TracerouteEngine::new(&dp);
    let fwd = engine.trace_with_sessions(
        &StartLocation::node_vrf("client", "default"),
        flow,
        &mut sessions,
    );
    assert_eq!(fwd[0].disposition, FlowDisposition::Accepted);
    assert_eq!(sessions.len(), 1);

    let rev = engine.trace_with_sessions(
        &StartLocation::node_vrf("server", "default"),
        build_return_flow(flow),
        &mut sessions,
    );
    assert_eq!(rev[0].disposition, FlowDisposition::Accepted);
}

#[test]
fn junos_srx_zones_and_policies_roundtrip_and_stateful_trace() {
    let raw = concat!(
        "set system host-name srx-fw\n",
        "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\n",
        "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/24\n",
        "set security zones security-zone trust interfaces ge-0/0/0.0\n",
        "set security zones security-zone untrust interfaces ge-0/0/1.0\n",
        "set security policies from-zone trust to-zone untrust policy allow-ssh match source-address 192.0.2.0/24\n",
        "set security policies from-zone trust to-zone untrust policy allow-ssh match destination-address 198.51.100.0/24\n",
        "set security policies from-zone trust to-zone untrust policy allow-ssh match application junos-ssh\n",
        "set security policies from-zone trust to-zone untrust policy allow-ssh then permit\n",
        "set security policies from-zone trust to-zone untrust policy allow-ssh then log session-init\n",
    );
    let ir = roundtrip_fw(Platform::JuniperJunos, raw);
    assert_eq!((zone_count(&ir), ir.neutral.zone_policies().len()), (2, 1));
    let p = &ir.neutral.zone_policies()[0];
    assert_eq!(p.name, "allow-ssh");
    assert!(p.applications.contains("junos-ssh") && p.log);

    let dp = fw_dp(ir.neutral);
    assert_bidir_accepted(&dp, tcp_flow(CLIENT_IP, SERVER_IP, 54000, 22));
    assert_trace_disp(
        &dp,
        "server",
        tcp_flow(SERVER_IP, CLIENT_IP, 54001, 22),
        FlowDisposition::DeniedOut,
    );
}

#[test]
fn fortios_codec_covers_addresses_deny_and_service_emission() {
    let fgt_raw = "config system zone\n    edit \"dmz\"\n        set interface \"port3\" \"port4\"\n        set intrazone deny\n    next\nend\n\
        config firewall address\n    edit \"NET_TRUST\"\n        set subnet 192.0.2.0 255.255.255.0\n    next\n    edit \"NET_DMZ\"\n        set subnet 203.0.113.0/24\n    next\nend\n\
        config firewall policy\n    edit 1\n        set name \"trust-to-dmz\"\n        set srcintf \"port1\"\n        set dstintf \"dmz\"\n        set srcaddr \"NET_TRUST\"\n        set dstaddr \"NET_DMZ\"\n        set service \"ALL\"\n        set action accept\n        set logtraffic disable\n    next\n\
        \x20   edit 2\n        set name \"block-any\"\n        set srcintf \"any\"\n        set dstintf \"any\"\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set service \"HTTP\"\n        set action deny\n        set logtraffic utm\n    next\nend\n";
    let mut fgt_ir = parse_device(Platform::FortinetFortios, fgt_raw);
    assert_eq!(
        fgt_ir.neutral.security_zones().expect("zones")["dmz"].intra_zone_action,
        AclAction::Deny
    );
    assert_eq!(fgt_ir.neutral.zone_policies().len(), 2);
    assert_eq!(fgt_ir.neutral.zone_policies()[1].action, AclAction::Deny);
    assert!(fgt_ir.neutral.zone_policies()[1].log);

    let rule = [
        IpProtocol::Tcp,
        IpProtocol::Udp,
        IpProtocol::Icmp,
        IpProtocol::Icmpv6,
        IpProtocol::Igmp,
        IpProtocol::Gre,
        IpProtocol::Esp,
        IpProtocol::Ah,
        IpProtocol::Ospf,
        IpProtocol::Number(132),
    ]
    .into_iter()
    .fold(
        ZonePolicyRule::new("proto-ports", AclAction::Permit)
            .with_src_zone("dmz")
            .with_dst_zone("port1")
            .with_dst_port(PortRange::single(80))
            .with_dst_port(PortRange::single(53))
            .with_dst_port(PortRange::new(8000, 8080).expect("range")),
        ZonePolicyRule::with_ip_protocol,
    );
    fgt_ir
        .neutral
        .security_mut()
        .zone_policies
        .push(Arc::new(rule));
    let rendered = render_platform(&from_model(fgt_ir.neutral), Platform::FortinetFortios);
    assert!(rendered.lines().count() > 5);
}

#[test]
fn ios_zbfw_and_srx_cover_pass_drop_and_address_books() {
    let ios_raw = "zone security trust\nzone security dmz\nzone security untrust\n\
        class-map type inspect match-all web-cls\n match protocol http\n match protocol https\n\
        policy-map type inspect multi-pmap\n class type inspect web-cls\n  pass\n class class-default\n  drop log\n\
        zone-pair security trust-dmz source trust destination dmz\n service-policy type inspect multi-pmap\n\
        zone-pair security dmz-untrust source dmz destination untrust\n";
    let ios_ir = parse_device(Platform::CiscoIos, ios_raw);
    assert_eq!(ios_ir.neutral.zone_policies().len(), 3);
    assert!(!ios_ir.neutral.zone_policies()[0].stateful);
    assert_eq!(ios_ir.neutral.zone_policies()[1].action, AclAction::Deny);
    assert!(ios_ir.neutral.zone_policies()[1].log);
    let ios_relowered = parse_device(
        Platform::CiscoIos,
        &render_platform(&ios_ir, Platform::CiscoIos),
    );
    assert_eq!(ios_relowered.neutral.zone_policies().len(), 3);

    let srx_raw = concat!(
        "set security zones security-zone trust interfaces ge-0/0/0.0\n",
        "set security zones security-zone trust address-book address SUBNET_A 192.0.2.0/24\n",
        "set security zones security-zone untrust interfaces ge-0/0/1.0\n",
        "set security zones security-zone untrust address-book address SUBNET_B 198.51.100.0/24\n",
        "set security policies from-zone trust to-zone untrust policy allow-ab match source-address SUBNET_A\n",
        "set security policies from-zone trust to-zone untrust policy allow-ab match destination-address SUBNET_B\n",
        "set security policies from-zone trust to-zone untrust policy allow-ab match application any\n",
        "set security policies from-zone trust to-zone untrust policy allow-ab then permit\n",
        "set security policies from-zone any to-zone any policy deny-rest match source-address any\n",
        "set security policies from-zone any to-zone any policy deny-rest match destination-address any\n",
        "set security policies from-zone any to-zone any policy deny-rest match application junos-http\n",
        "set security policies from-zone any to-zone any policy deny-rest then deny\n",
    );
    let srx_ir = parse_device(Platform::JuniperJunos, srx_raw);
    assert_eq!(srx_ir.neutral.zone_policies().len(), 2);
    assert_eq!(srx_ir.neutral.zone_policies()[0].src_prefixes.len(), 1);
    assert_eq!(srx_ir.neutral.zone_policies()[1].action, AclAction::Deny);
    let srx_relowered = parse_device(
        Platform::JuniperJunos,
        &render_platform(&from_model(srx_ir.neutral.clone()), Platform::JuniperJunos),
    );
    assert_eq!(
        srx_relowered.neutral.zone_policies(),
        srx_ir.neutral.zone_policies()
    );
}

#[test]
fn dataplane_firewall_icmp_sessions_and_symbolic_app_rules() {
    let mut fw = base_two_zone_fw_model();
    fw.security_mut().zone_policies.insert(
        0,
        Arc::new(
            ZonePolicyRule::new("deny-http", AclAction::Deny)
                .with_src_zone("trust")
                .with_dst_zone("untrust")
                .with_application("HTTP"),
        ),
    );
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-icmp", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_application("PING")
            .with_stateful(true),
    ));
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-v6-ospf", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_src_prefix(ip_pfx("2001:db8:1::/64"))
            .with_dst_prefix(ip_pfx("2001:db8:2::/64"))
            .with_ip_protocol(IpProtocol::Ospf)
            .with_ip_protocol(IpProtocol::Gre)
            .with_ip_protocol(IpProtocol::Esp)
            .with_ip_protocol(IpProtocol::Ah)
            .with_ip_protocol(IpProtocol::Igmp)
            .with_ip_protocol(IpProtocol::Icmpv6)
            .with_ip_protocol(IpProtocol::Number(132)),
    ));

    let mut arena = BddArena::new();
    let compiled = compile_zone_policy_to_bdds(&mut arena, &fw, "trust", "untrust")
        .expect("compile zone policy");
    assert!(!compiled.permit_bdd.is_false());
    assert!(!compiled.deny_bdd.is_false());

    let dp = fw_dp(fw);
    let bidir = assert_bidir_accepted(&dp, icmp_echo(CLIENT_IP, SERVER_IP));
    assert_eq!(bidir[0].reverse_flow.expect("rev").icmp_type, 0);

    let icmpv6 = Flow {
        icmp_type: 128,
        ..flow_with(
            IpAddr::V6(v6_addr("2001:db8:1::1")),
            IpAddr::V6(v6_addr("2001:db8:2::1")),
            58,
            0,
            0,
            TcpFlags::NONE,
        )
    };
    assert_eq!(build_return_flow(icmpv6).icmp_type, 129);
}
