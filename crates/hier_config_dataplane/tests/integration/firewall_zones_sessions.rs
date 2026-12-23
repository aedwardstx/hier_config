//! Integration tests for Security Zones, Stateful Firewall Sessions,
//! Symbolic Zone Policy BDD Compilation, and `FortiOS` / Cisco IOS ZBFW / Junos SRX
//! lossless round-trips.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_dataplane::{
    Dataplane, FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine,
};
use hier_config_forwarding::{
    FirewallSessionTable, build_return_flow, compile_zone_policy_to_bdds,
};
use hier_config_ir::{
    AclAction, FirewallSessionConfig, IpProtocol, NeutralConfig, NeutralDeviceConfig, PortRange,
    ZonePolicyRule,
};
use hier_config_symbolic::{BddArena, Flow, TcpFlags};
use hier_config_topology::NetworkSnapshot;

use crate::common::{
    add_zones, assert_empty_residual, assert_neutral_roundtrip, assert_trace_disp,
    assert_witnesses_reproduce, bdd_dst_v4, bdd_src_v4, flow_with, from_model, fw_two_hosts,
    host_v4, icmp_flow_v4 as icmp_echo, ip_pfx, make_iface, model_with_ifaces, parse_device,
    render_platform, sym_reach, tcp_flow_v4 as tcp_flow, v4a, v6_addr,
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
    let mut arena = BddArena::new();
    let client = StartLocation::node_vrf("client", "default");

    assert_trace_disp(
        &dp,
        "client",
        icmp_echo(v4a(192, 0, 2, 10), v4a(203, 0, 113, 10)),
        FlowDisposition::DeniedOut,
    );

    let src_bdd = bdd_src_v4(&mut arena, "192.0.2.10/32");
    let dst_bdd = bdd_dst_v4(&mut arena, "198.51.100.10/32");
    let query = arena.and(src_bdd, dst_bdd).expect("and");
    let reach = sym_reach(&dp, &mut arena, &client, query);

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
    assert_eq!(srx_ir.neutral.zone_policies()[0].src_prefixes().len(), 1);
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

#[test]
fn unsynced_ecmp_firewalls_do_not_leak_sessions_across_branches() {
    use crate::common::static_ip;
    use hier_config_dataplane::ReturnSessionStatus;
    use hier_config_ir::DEFAULT_VRF;

    // Topology:
    // client (10.0.0.10/24) -> edge_l (ECMP to fw1 & fw2) -> fw1 / fw2 (NO HA!) -> edge_r (ECMP back to fw1 & fw2) -> server (10.0.9.10/24)
    let mut edge_l = model_with_ifaces(
        "edge_l",
        &[
            ("eth0", "10.0.0.1/24"),
            ("eth1", "10.1.1.1/30"),
            ("eth2", "10.1.2.1/30"),
        ],
    );
    edge_l.routing_mut().static_routes.push(static_ip(
        DEFAULT_VRF,
        "10.0.9.0/24",
        v4a(10, 1, 1, 2),
    ));
    edge_l.routing_mut().static_routes.push(static_ip(
        DEFAULT_VRF,
        "10.0.9.0/24",
        v4a(10, 1, 2, 2),
    ));

    let make_unsynced_fw =
        |name: &str, left_ip: &str, right_ip: &str, left_gw: Ipv4Addr, right_gw: Ipv4Addr| {
            let mut fw = model_with_ifaces(name, &[("in0", left_ip), ("out0", right_ip)]);
            add_zones(&mut fw, &[("trust", "in0"), ("untrust", "out0")]);
            // Explicitly NO HA group!
            fw.security_mut().firewall_sessions = FirewallSessionConfig {
                enabled: true,
                match_return_flows: true,
                pre_nat_zone_policy: false,
            };
            fw.security_mut().zone_policies.push(Arc::new(
                ZonePolicyRule::new("allow-out", AclAction::Permit)
                    .with_src_zone("trust")
                    .with_dst_zone("untrust")
                    .with_ip_protocol(IpProtocol::Tcp)
                    .with_dst_port(PortRange::single(443))
                    .with_stateful(true),
            ));
            fw.routing_mut()
                .static_routes
                .push(static_ip(DEFAULT_VRF, "10.0.9.0/24", right_gw));
            fw.routing_mut()
                .static_routes
                .push(static_ip(DEFAULT_VRF, "10.0.0.0/24", left_gw));
            fw
        };

    let fw1 = make_unsynced_fw(
        "fw1",
        "10.1.1.2/30",
        "10.2.1.1/30",
        v4a(10, 1, 1, 1),
        v4a(10, 2, 1, 2),
    );
    let fw2 = make_unsynced_fw(
        "fw2",
        "10.1.2.2/30",
        "10.2.2.1/30",
        v4a(10, 1, 2, 1),
        v4a(10, 2, 2, 2),
    );

    let mut edge_r = model_with_ifaces(
        "edge_r",
        &[
            ("eth0", "10.0.9.1/24"),
            ("eth1", "10.2.1.2/30"),
            ("eth2", "10.2.2.2/30"),
        ],
    );
    edge_r.routing_mut().static_routes.push(static_ip(
        DEFAULT_VRF,
        "10.0.0.0/24",
        v4a(10, 2, 1, 1),
    ));
    edge_r.routing_mut().static_routes.push(static_ip(
        DEFAULT_VRF,
        "10.0.0.0/24",
        v4a(10, 2, 2, 1),
    ));

    let snap = NetworkSnapshot::new()
        .with_device("edge_l", from_model(edge_l))
        .with_device("fw1", from_model(fw1))
        .with_device("fw2", from_model(fw2))
        .with_device("edge_r", from_model(edge_r))
        .with_host(host_v4("client", "10.0.0.10/24", v4a(10, 0, 0, 1)))
        .with_host(host_v4("server", "10.0.9.10/24", v4a(10, 0, 9, 1)));
    let dp = Dataplane::from_snapshot(&snap);
    let flow = tcp_flow(v4a(10, 0, 0, 10), v4a(10, 0, 9, 10), 50000, 443);
    let bidir = TracerouteEngine::new(&dp)
        .trace_bidirectional(&StartLocation::node_vrf("client", DEFAULT_VRF), flow);

    assert_eq!(
        bidir.len(),
        2,
        "expected 2 ECMP forward branches (fw1 & fw2)"
    );
    for res in &bidir {
        assert_eq!(res.forward_trace.disposition, FlowDisposition::Accepted);
        let fw_session_count = res
            .sessions
            .entries()
            .iter()
            .filter(|e| e.node == "fw1" || e.node == "fw2")
            .count();
        assert_eq!(
            fw_session_count, 1,
            "each forward branch must ONLY hold its own firewall's session, not the sibling branch's"
        );
        assert_eq!(res.reverse_traces.len(), 2);
        let accepted = res
            .reverse_traces
            .iter()
            .filter(|t| t.disposition == FlowDisposition::Accepted)
            .count();
        let asym_dropped = res
            .reverse_traces
            .iter()
            .filter(|t| t.disposition == FlowDisposition::AsymmetricFirewallDrop)
            .count();
        assert_eq!(
            accepted, 1,
            "only symmetric return through same FW should succeed"
        );
        assert_eq!(
            asym_dropped, 1,
            "return through unsynced sibling FW must be AsymmetricFirewallDrop"
        );
        assert_eq!(
            res.return_session_status,
            ReturnSessionStatus::AsymmetricFirewallDrop
        );
    }
}

#[test]
fn zoned_stateful_nat64_return_and_interface_scoping() {
    use hier_config_ir::{DEFAULT_VRF, NatDirection, NatKind, NatRule, NeutralInterface};
    use hier_config_topology::HostEndpoint;

    let mut fw = model_with_ifaces("fw", &[]);
    let mut eth0 = NeutralInterface::new("eth0");
    eth0.l3_mut()
        .ipv6_addresses
        .push("2001:db8:1::1/64".parse().expect("v6"));
    let mut eth1 = NeutralInterface::new("eth1");
    eth1.l3_mut()
        .ipv4_addresses
        .push("198.51.100.1/24".parse().expect("v4"));
    fw.interfaces.insert("eth0".into(), eth0);
    fw.interfaces.insert("eth1".into(), eth1);
    add_zones(&mut fw, &[("IPV6_TRUST", "eth0"), ("IPV4_UNTRUST", "eth1")]);
    fw.security_mut().firewall_sessions = FirewallSessionConfig {
        enabled: true,
        match_return_flows: true,
        pre_nat_zone_policy: false,
    };
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-nat64-out", AclAction::Permit)
            .with_src_zone("IPV6_TRUST")
            .with_dst_zone("IPV4_UNTRUST")
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(80))
            .with_stateful(true),
    ));
    fw.security_mut().nat_rules.push(NatRule {
        name: "nat64-wkp".into(),
        direction: NatDirection::Destination,
        kind: NatKind::DynamicPool,
        match_acl: None,
        match_prefix: Some(ip_pfx("64:ff9b::/96")),
        translated_prefix: Some(ip_pfx("198.51.100.1/32")),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("eth0".into()),
        vrf: Some(DEFAULT_VRF.into()),
        overload: true,
        match_route_map: None,
        reversible: true,
    });

    let snap = NetworkSnapshot::new()
        .with_device("fw", from_model(fw))
        .with_host(
            HostEndpoint::new("v6client", "eth0")
                .with_ipv6("2001:db8:1::10/64".parse().expect("v6"))
                .with_gateway_ipv6(v6_addr("2001:db8:1::1")),
        )
        .with_host(host_v4(
            "v4server",
            "198.51.100.20/24",
            v4a(198, 51, 100, 1),
        ));
    let dp = Dataplane::from_snapshot(&snap);
    let flow = flow_with(
        IpAddr::V6(v6_addr("2001:db8:1::10")),
        IpAddr::V6(v6_addr("64:ff9b::198.51.100.20")),
        6,
        40000,
        80,
        TcpFlags::from_bits(TcpFlags::SYN),
    );
    let bidir = TracerouteEngine::new(&dp)
        .trace_bidirectional(&StartLocation::node_vrf("v6client", DEFAULT_VRF), flow);
    assert_eq!(bidir.len(), 1);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        bidir[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted,
        "zoned stateful NAT64 return flow must match forward session"
    );
}

#[test]
fn stateless_zone_policy_rule_does_not_install_session() {
    use hier_config_ir::{DEFAULT_VRF, NatDirection, NatKind, NatRule};

    let mut fw = model_with_ifaces(
        "fw",
        &[("port1", "192.0.2.1/24"), ("port2", "198.51.100.1/24")],
    );
    add_zones(&mut fw, &[("trust", "port1"), ("untrust", "port2")]);
    fw.security_mut().firewall_sessions = FirewallSessionConfig {
        enabled: true,
        match_return_flows: true,
        pre_nat_zone_policy: true,
    };
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("stateless-out", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_stateful(false),
    ));
    fw.security_mut().nat_rules.push(NatRule {
        name: "dnat-srv".into(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(ip_pfx("198.51.100.99/32")),
        translated_prefix: Some(ip_pfx("198.51.100.10/32")),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("port1".into()),
        vrf: Some(DEFAULT_VRF.into()),
        overload: false,
        match_route_map: None,
        reversible: true,
    });
    let dp = fw_dp(fw);
    let mut sessions = FirewallSessionTable::new();
    let flow = tcp_flow(CLIENT_IP, v4a(198, 51, 100, 99), 50000, 443);
    let traces = TracerouteEngine::new(&dp).trace_with_sessions(
        &StartLocation::node_vrf("client", DEFAULT_VRF),
        flow,
        &mut sessions,
    );
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    assert!(
        sessions.entries().is_empty(),
        "stateless zone policy rule must never install a FirewallSessionEntry"
    );
}

#[test]
fn vip_lb_records_nat_sessions_for_bidirectional_return() {
    use hier_config_ir::{DEFAULT_VRF, LoadBalancerPool, PoolMember, SnatMode, VirtualServer};

    let mut lb = model_with_ifaces(
        "lb",
        &[("port1", "192.0.2.1/24"), ("port2", "198.51.100.1/24")],
    );
    let mut pool = LoadBalancerPool::new("web_pool");
    pool.members
        .push(PoolMember::new(IpAddr::V4(SERVER_IP), 8443));
    lb.services_mut().lb_pools.insert("web_pool".into(), pool);
    let mut vs = VirtualServer::new("web_vip", IpAddr::V4(v4a(203, 0, 113, 10)), "web_pool");
    vs.vip_port = Some(443);
    vs.protocol = Some(6);
    vs.snat = SnatMode::Pool(IpAddr::V4(v4a(198, 51, 100, 1)));
    lb.services_mut()
        .virtual_servers
        .insert("web_vip".into(), vs);

    let snap = NetworkSnapshot::new()
        .with_device("lb", from_model(lb))
        .with_host(host_v4("client", "192.0.2.10/24", v4a(192, 0, 2, 1)))
        .with_host(host_v4("server", "198.51.100.10/24", v4a(198, 51, 100, 1)));
    let dp = Dataplane::from_snapshot(&snap);
    let flow = tcp_flow(CLIENT_IP, v4a(203, 0, 113, 10), 50000, 443);
    let bidir = TracerouteEngine::new(&dp)
        .trace_bidirectional(&StartLocation::node_vrf("client", DEFAULT_VRF), flow);
    assert_eq!(bidir.len(), 1);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        bidir[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted,
        "return flow from LB pool member must reverse-SNAT and reverse-DNAT back to client"
    );
    let lb_rev_hop = bidir[0].reverse_traces[0]
        .hops
        .iter()
        .find(|h| h.node == "lb")
        .expect("lb hop on return path");
    assert!(
        lb_rev_hop.steps.iter().any(|s| matches!(
            s,
            TraceHopStep::Transformed {
                translated_ip,
                ..
            } if *translated_ip == IpAddr::V4(CLIENT_IP)
        )),
        "expected reverse SNAT restoring client IP"
    );
    assert!(
        lb_rev_hop.steps.iter().any(|s| matches!(
            s,
            TraceHopStep::Transformed {
                translated_ip,
                ..
            } if *translated_ip == IpAddr::V4(v4a(203, 0, 113, 10))
        )),
        "expected reverse DNAT restoring VIP IP"
    );
}

#[test]
fn hop0_ttl_none_and_some64_behave_identically() {
    use crate::common::{empty_acl_line, insert_acl};
    use hier_config_dataplane::PacketMeta;
    use hier_config_ir::{DEFAULT_VRF, TtlMatch};

    let mut fw = model_with_ifaces(
        "fw",
        &[("port1", "192.0.2.1/24"), ("port2", "198.51.100.1/24")],
    );
    let mut line = empty_acl_line(AclAction::Permit);
    line.ttl = Some(TtlMatch::eq(64));
    insert_acl(&mut fw, "REQUIRE_TTL_64", vec![line]);
    fw.interfaces
        .get_mut("port1")
        .expect("port1")
        .security_mut()
        .ingress_ipv4_acl = Some("REQUIRE_TTL_64".into());

    let dp = fw_dp(fw);
    let engine = TracerouteEngine::new(&dp);
    let start = StartLocation::node_vrf("client", DEFAULT_VRF);
    let flow = tcp_flow(CLIENT_IP, SERVER_IP, 50000, 443);

    let t_none = engine.trace_with_meta(&start, flow, PacketMeta::default());
    let t_some64 = engine.trace_with_meta(&start, flow, PacketMeta::default().with_ttl(64));
    assert_eq!(
        t_none[0].disposition, t_some64[0].disposition,
        "meta.ttl = None and meta.ttl = Some(64) must produce identical hop-1 TTL"
    );
    assert_eq!(t_none[0].disposition, FlowDisposition::Accepted);
}

#[test]
fn inline_nfv_rewrite_dscp_propagates_to_downstream_acl() {
    use crate::common::{empty_acl_line, insert_acl};
    use hier_config_ir::{DEFAULT_VRF, TransparentBridgeChain};
    use hier_config_topology::{Layer1Topology, NodeInterface};

    let mut r1 = model_with_ifaces("r1", &[("eth0", "192.0.2.1/24")]);
    r1.routing_mut()
        .static_routes
        .push(crate::common::static_ip(
            DEFAULT_VRF,
            "198.51.100.0/24",
            v4a(192, 0, 2, 2),
        ));

    let mut fw = model_with_ifaces(
        "fw",
        &[("port1", "192.0.2.2/24"), ("port2", "198.51.100.1/24")],
    );
    let mut line = empty_acl_line(AclAction::Permit);
    line.dscps.push(46);
    insert_acl(&mut fw, "REQUIRE_EF_DSCP", vec![line]);
    fw.interfaces
        .get_mut("port1")
        .expect("port1")
        .security_mut()
        .ingress_ipv4_acl = Some("REQUIRE_EF_DSCP".into());

    let mut nfv_dev = model_with_ifaces("nfv1", &[]);
    nfv_dev
        .interfaces
        .insert("in0".into(), make_iface("in0", &[]));
    nfv_dev
        .interfaces
        .insert("out0".into(), make_iface("out0", &[]));
    let mut chain = TransparentBridgeChain::new("chain1", "in0", "out0");
    chain.rewrite_dscp = Some(46);
    nfv_dev.switching_mut().transparent_bridges.push(chain);

    let mut l1 = Layer1Topology::new();
    l1.add_bidirectional_edge(
        NodeInterface::new("r1", "eth0"),
        NodeInterface::new("nfv1", "in0"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("nfv1", "out0"),
        NodeInterface::new("fw", "port1"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("fw", "port2"),
        NodeInterface::new("server", "eth0"),
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", from_model(r1))
        .with_device("fw", from_model(fw))
        .with_device("nfv1", from_model(nfv_dev))
        .with_host(host_v4("server", "198.51.100.10/24", v4a(198, 51, 100, 1)))
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);
    let flow = tcp_flow(v4a(192, 0, 2, 1), SERVER_IP, 50000, 443);
    let traces =
        TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf("r1", DEFAULT_VRF), flow);
    assert_eq!(
        traces[0].disposition,
        FlowDisposition::Accepted,
        "InlineNfvHop::rewrite_dscp(46) must propagate to downstream peer's DSCP-46 ingress ACL"
    );
}

#[test]
fn trace_witness_and_bidirectional_witness_honor_dscp_and_ttl() {
    use crate::common::{empty_acl_line, insert_acl};
    use hier_config_dataplane::PacketMeta;
    use hier_config_ir::{DEFAULT_VRF, TtlMatch};
    use hier_config_symbolic::FlowWitness;

    let mut fw = base_two_zone_fw_model();
    let mut line = empty_acl_line(AclAction::Permit);
    line.dscps.push(26);
    line.ttl = Some(TtlMatch::eq(64));
    insert_acl(&mut fw, "AF31_TTL64", vec![line]);
    fw.interfaces
        .get_mut("port1")
        .expect("port1")
        .security_mut()
        .ingress_ipv4_acl = Some("AF31_TTL64".into());

    let dp = fw_dp(fw);
    let engine = TracerouteEngine::new(&dp);
    let start = StartLocation::node_vrf("client", DEFAULT_VRF);
    let flow = tcp_flow(CLIENT_IP, SERVER_IP, 51000, 443);

    let ok_witness = FlowWitness::new(flow, PacketMeta::with_dscp(26));
    let deny_witness = FlowWitness::new(flow, PacketMeta::with_dscp(0));

    assert_eq!(
        engine.trace_witness(&start, ok_witness)[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        engine.trace_witness(&start, deny_witness)[0].disposition,
        FlowDisposition::DeniedIn
    );

    let bidir = engine.trace_bidirectional_witness(&start, ok_witness);
    assert_eq!(bidir.len(), 1);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        bidir[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted
    );
}

#[test]
fn session_checkpoint_rollback_isolates_all_four_session_tables() {
    use hier_config_dataplane::Nat64SessionEntry;
    use hier_config_forwarding::CbacSessionEntry;
    use hier_config_forwarding::firewall::NatSessionEntry;
    use hier_config_ir::NatDirection;

    let mut tbl = FirewallSessionTable::new();
    let f1 = tcp_flow(CLIENT_IP, SERVER_IP, 40000, 443);
    tbl.insert_forward_session("fw1", f1, "trust", "untrust", "r1");
    let cp = tbl.checkpoint();

    let f2 = tcp_flow(CLIENT_IP, SERVER_IP, 40001, 443);
    tbl.insert_forward_session("fw2", f2, "trust", "untrust", "r2");
    tbl.insert_nat_session(NatSessionEntry {
        node: "fw2".into(),
        forward_direction: NatDirection::Source,
        original_ip: IpAddr::V4(CLIENT_IP),
        translated_ip: IpAddr::V4(v4a(198, 51, 100, 1)),
        original_port: 40001,
        translated_port: 40001,
        ip_protocol: 6,
        rule_name: "snat".into(),
    });
    tbl.insert_cbac_session(CbacSessionEntry {
        node: "fw2".into(),
        inspected_iface: "port2".into(),
        inspected_on_egress: true,
        src_ip: IpAddr::V4(CLIENT_IP),
        dst_ip: IpAddr::V4(SERVER_IP),
        ip_protocol: 6,
        src_port: 40001,
        dst_port: 443,
        group_name: "CBAC1".into(),
    });
    tbl.insert_nat64_session(Nat64SessionEntry {
        node: "fw2".into(),
        rule_name: "nat64".into(),
        client_v6: v6_addr("2001:db8:1::10"),
        server_v6: v6_addr("64:ff9b::198.51.100.10"),
        translated_src_v4: v4a(198, 51, 100, 1),
        translated_dst_v4: SERVER_IP,
        client_proto: 6,
        translated_proto: 6,
        src_port: 40001,
        dst_port: 443,
    });
    assert_eq!(tbl.entries().len(), 2);
    assert_eq!(tbl.nat_entries().len(), 1);
    assert_eq!(tbl.cbac_entries().len(), 1);
    assert_eq!(tbl.nat64_entries().len(), 1);

    tbl.rollback(cp);
    assert_eq!(tbl.entries().len(), 1);
    assert_eq!(tbl.entries()[0].node, "fw1");
    assert!(tbl.nat_entries().is_empty());
    assert!(tbl.cbac_entries().is_empty());
    assert!(tbl.nat64_entries().is_empty());
}

#[test]
fn nat64_interface_scoping_and_ha_nat64_cbac_return_symmetry() {
    use hier_config_dataplane::Nat64SessionEntry;
    use hier_config_dataplane::trace_extensions::eval_concrete_nat64;
    use hier_config_forwarding::CbacSessionEntry;
    use hier_config_ir::{DEFAULT_VRF, NatDirection, NatKind, NatRule, VendorExtension};

    // 1. Interface scoping on eval_concrete_nat64:
    let mut cfg = model_with_ifaces(
        "fw",
        &[("eth0", "192.0.2.1/24"), ("eth1", "198.51.100.1/24")],
    );
    cfg.security_mut().nat_rules.push(NatRule {
        name: "nat64-egress-eth1".into(),
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_acl: None,
        match_prefix: Some(ip_pfx("64:ff9b::/96")),
        translated_prefix: Some(ip_pfx("198.51.100.1/32")),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("eth1".into()),
        vrf: Some(DEFAULT_VRF.into()),
        overload: true,
        match_route_map: None,
        reversible: true,
    });
    let v6_flow = flow_with(
        IpAddr::V6(v6_addr("2001:db8:1::10")),
        IpAddr::V6(v6_addr("64:ff9b::198.51.100.20")),
        6,
        40000,
        80,
        TcpFlags::from_bits(TcpFlags::SYN),
    );
    // Ingress stage (egress_iface = None) must NOT fire an egress-scoped Source rule!
    assert!(
        eval_concrete_nat64(&cfg, "fw", DEFAULT_VRF, Some("eth0"), None, v6_flow, None).is_none()
    );
    // Wrong egress interface must NOT fire!
    assert!(
        eval_concrete_nat64(
            &cfg,
            "fw",
            DEFAULT_VRF,
            Some("eth0"),
            Some("eth2"),
            v6_flow,
            None
        )
        .is_none()
    );
    // Exact egress interface eth1 MUST fire!
    assert!(
        eval_concrete_nat64(
            &cfg,
            "fw",
            DEFAULT_VRF,
            Some("eth0"),
            Some("eth1"),
            v6_flow,
            None
        )
        .is_some()
    );

    // 2. HA NAT64 + HA CBAC return symmetry across state-synced peers:
    let make_ha_dev = |name: &str| {
        let mut dev = from_model(model_with_ifaces(name, &[("eth0", "192.0.2.1/24")]));
        let mut ve = VendorExtension::for_platform(Platform::CiscoIos);
        ve.data_mut()
            .extra_attributes
            .insert("ha_group".into(), "cluster-a".into());
        dev.vendor_ext = Some(Arc::new(ve));
        dev
    };
    let snap = NetworkSnapshot::new()
        .with_device("fw1", make_ha_dev("fw1"))
        .with_device("fw2", make_ha_dev("fw2"))
        .with_device(
            "fw3",
            from_model(model_with_ifaces("fw3", &[("eth0", "192.0.2.2/24")])),
        );

    let mut sessions = FirewallSessionTable::new();
    sessions.insert_nat64_session(Nat64SessionEntry {
        node: "fw1".into(),
        rule_name: "nat64-ha".into(),
        client_v6: v6_addr("2001:db8:1::10"),
        server_v6: v6_addr("64:ff9b::198.51.100.20"),
        translated_src_v4: v4a(198, 51, 100, 1),
        translated_dst_v4: v4a(198, 51, 100, 20),
        client_proto: 6,
        translated_proto: 6,
        src_port: 40000,
        dst_port: 80,
    });
    assert!(
        sessions
            .find_reverse_nat64_ha(
                &snap,
                "fw2",
                v4a(198, 51, 100, 20),
                v4a(198, 51, 100, 1),
                6,
                80,
                40000
            )
            .is_some(),
        "HA peer fw2 must match fw1's NAT64 session"
    );
    assert!(
        sessions
            .find_reverse_nat64_ha(
                &snap,
                "fw3",
                v4a(198, 51, 100, 20),
                v4a(198, 51, 100, 1),
                6,
                80,
                40000
            )
            .is_none(),
        "non-HA peer fw3 must NOT match fw1's NAT64 session"
    );

    sessions.insert_cbac_session(CbacSessionEntry {
        node: "fw1".into(),
        inspected_iface: "Gi0/1".into(),
        inspected_on_egress: true,
        src_ip: IpAddr::V4(CLIENT_IP),
        dst_ip: IpAddr::V4(SERVER_IP),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
        group_name: "INSPECT_OUT".into(),
    });
    let rev_flow = build_return_flow(tcp_flow(CLIENT_IP, SERVER_IP, 50000, 443));
    assert!(
        sessions
            .find_cbac_return_session_ha(&snap, "fw2", "Gi0/2", true, rev_flow)
            .is_some(),
        "HA peer fw2 must match fw1's CBAC session"
    );
    assert!(
        sessions
            .find_cbac_return_session_ha(&snap, "fw3", "Gi0/1", true, rev_flow)
            .is_none(),
        "non-HA peer fw3 must NOT match fw1's CBAC session"
    );
}

#[test]
fn acl_resolutions_fqdn_ipv6_in_place_and_zone_lb_meta_threading() {
    use crate::common::{empty_acl_line, empty_ipv6_acl_line, insert_acl};
    use hier_config_dataplane::PacketMeta;
    use hier_config_dataplane::load_balancer::{ConcreteLbDecision, eval_concrete_lb_with_meta};
    use hier_config_forwarding::firewall::evaluate_zone_pair_full_with_meta;
    use hier_config_ir::{
        DEFAULT_VRF, Ipv6AccessList, LoadBalancerPool, NetworkObjectGroup, PoolMember,
        VirtualServer,
    };
    use hier_config_symbolic::{
        acl::test_filter_full_with_resolutions, acl::test_ipv6_filter_full_with_resolutions,
    };
    use hier_config_topology::RuntimeResolutions;

    let mut cfg = model_with_ifaces(
        "fw",
        &[("port1", "192.0.2.1/24"), ("port2", "198.51.100.1/24")],
    );
    let mut og = NetworkObjectGroup::new("API_FQDN");
    og.extra_mut().fqdns.push("api.example.com".into());
    cfg.security_mut()
        .network_object_groups
        .insert("API_FQDN", Arc::new(og));

    let mut v4_line = empty_acl_line(AclAction::Permit);
    v4_line.dst_object_group = Some("API_FQDN".into());
    v4_line.dscps.push(46);
    insert_acl(&mut cfg, "ALLOW_API_V4", vec![v4_line]);

    let mut v6_line = empty_ipv6_acl_line(AclAction::Permit);
    v6_line.dst_object_group = Some("API_FQDN".into());
    v6_line.dscps.push(46);
    cfg.security_mut().ipv6_acls.insert_val(
        "ALLOW_API_V6",
        Ipv6AccessList {
            name: "ALLOW_API_V6".into(),
            lines: vec![v6_line],
        },
    );

    let mut res = RuntimeResolutions::default();
    res.insert_fqdn(
        "api.example.com",
        vec![ip_pfx("198.51.100.10/32"), ip_pfx("2001:db8:2::10/128")],
    );

    // 1. Direct IPv4 & IPv6 FQDN object-group resolution with PacketMeta:
    let f4 = tcp_flow(CLIENT_IP, SERVER_IP, 50000, 443);
    let acl4 = &cfg.ipv4_acls().expect("v4")["ALLOW_API_V4"];
    assert_eq!(
        test_filter_full_with_resolutions(
            Some(&cfg),
            Some(&res),
            acl4,
            f4,
            PacketMeta::with_dscp(46),
            None,
            None
        )
        .action,
        AclAction::Permit
    );
    assert_eq!(
        test_filter_full_with_resolutions(
            Some(&cfg),
            None,
            acl4,
            f4,
            PacketMeta::with_dscp(46),
            None,
            None
        )
        .action,
        AclAction::Deny
    );

    let f6 = flow_with(
        IpAddr::V6(v6_addr("2001:db8:1::10")),
        IpAddr::V6(v6_addr("2001:db8:2::10")),
        6,
        50000,
        443,
        TcpFlags::from_bits(TcpFlags::SYN),
    );
    let acl6 = &cfg.ipv6_acls().expect("v6")["ALLOW_API_V6"];
    assert_eq!(
        test_ipv6_filter_full_with_resolutions(
            Some(&cfg),
            Some(&res),
            acl6,
            f6,
            PacketMeta::with_dscp(46),
            None,
            None
        )
        .action,
        AclAction::Permit
    );
    assert_eq!(
        test_ipv6_filter_full_with_resolutions(
            Some(&cfg),
            Some(&res),
            acl6,
            f6,
            PacketMeta::with_dscp(0),
            None,
            None
        )
        .action,
        AclAction::Deny
    );

    // 2. ACL-backed zone rule honors PacketMeta + RuntimeResolutions:
    add_zones(&mut cfg, &[("trust", "port1"), ("untrust", "port2")]);
    let mut zrule = ZonePolicyRule::new("allow-api-acl", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust");
    zrule
        .extras_mut()
        .match_ipv4_acls
        .push("ALLOW_API_V4".into());
    cfg.security_mut().zone_policies.push(Arc::new(zrule));
    let (dec_ok, _) = evaluate_zone_pair_full_with_meta(
        None,
        "fw",
        &cfg,
        "trust",
        "untrust",
        f4,
        PacketMeta::with_dscp(46),
        None,
        Some(&res),
        None,
        None,
    );
    assert_eq!(dec_ok.action, AclAction::Permit);
    let (dec_deny, _) = evaluate_zone_pair_full_with_meta(
        None,
        "fw",
        &cfg,
        "trust",
        "untrust",
        f4,
        PacketMeta::with_dscp(0),
        None,
        Some(&res),
        None,
        None,
    );
    assert_eq!(dec_deny.action, AclAction::Deny);

    // 3. VIP LB source_filter_acl honors PacketMeta + RuntimeResolutions:
    let mut src_acl_line = empty_acl_line(AclAction::Permit);
    src_acl_line.src_object_group = Some("API_FQDN".into());
    src_acl_line.dscps.push(46);
    insert_acl(&mut cfg, "LB_SRC_ACL", vec![src_acl_line]);
    let mut pool = LoadBalancerPool::new("p1");
    pool.members
        .push(PoolMember::new(IpAddr::V4(SERVER_IP), 8443));
    cfg.services_mut().lb_pools.insert("p1".into(), pool);
    let mut vs = VirtualServer::new("vip1", IpAddr::V4(v4a(203, 0, 113, 10)), "p1");
    vs.vip_port = Some(443);
    vs.protocol = Some(6);
    vs.source_filter_acl = Some("LB_SRC_ACL".into());
    cfg.services_mut().virtual_servers.insert("vip1".into(), vs);

    let snap = NetworkSnapshot::new()
        .with_device("fw", from_model(cfg))
        .with_host(host_v4("server", "198.51.100.10/24", v4a(198, 51, 100, 1)))
        .with_fqdn_resolution("api.example.com", vec![ip_pfx("192.0.2.10/32")]);
    let dp = Dataplane::from_snapshot(&snap);
    let vip_flow = tcp_flow(CLIENT_IP, v4a(203, 0, 113, 10), 50000, 443);
    assert!(matches!(
        eval_concrete_lb_with_meta(&dp, "fw", DEFAULT_VRF, vip_flow, PacketMeta::with_dscp(46)),
        Some(ConcreteLbDecision::FanOut(_))
    ));
    assert!(matches!(
        eval_concrete_lb_with_meta(&dp, "fw", DEFAULT_VRF, vip_flow, PacketMeta::with_dscp(0)),
        Some(ConcreteLbDecision::DeniedBySourceAcl { .. })
    ));
}
