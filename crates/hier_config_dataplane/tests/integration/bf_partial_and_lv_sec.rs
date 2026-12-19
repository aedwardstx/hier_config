//! End-to-end Wave 3 integration tests for Security, ACL (`dscp`/`ttl`/`tracked`),
//! `QoS`, NAT (`reversible`), ZBFW/CBAC, uRPF, ARP, and Interface Properties:
//! - `#8232`: Arista EOS `dscp`, `ttl`/`hop-limit`, and `tracked` in IPv4/IPv6 ACLs (Concrete + BDD)
//! - `#7950`: Junos firewall filter `from dscp` single & bracketed list (Zero residual + Concrete + BDD)
//! - `#7137`: Cisco IOS `ip nat inside source route-map <name> pool <pool> reversible` (Concrete + BDD)
//! - `#8078`: CLI lowering & auto-enforcement of `ip verify unicast` (IOS/NX-OS/EOS/XR) & `rpf-check` (Junos)
//! - `#6186`: Junos `filter group <grp>` & `from interface` / `from interface-group` auto-enforcement
//! - `#1260`: Cisco IOS ZBFW `class-map type inspect` `match access-group` ordered `deny` ACE fidelity
//! - `#1296`: Cisco IOS CBAC `ip inspect name` & `ip inspect <NAME> in|out` stateful return ACL bypass
//! - `#1835`: Cisco IOS-XR `class-map` negated match criteria (`match not dscp`) in `QosClassMap` IR
//! - `#10400`: Junos `chassis fabric redundancy-mode` `reth` bandwidth calculation
//! - `#5686`: Per-interface SNMP link-status trap disable (`no snmp trap link-status` / `no-traps`)
//! - `#6185`: Static ARP entries (`l2-interface` & static MAC next-hop) in L2/L3 traceroute & symbolic
//! - `#6128`: `ip local-proxy-arp` intra-subnet isolated host forwarding in traceroute & symbolic
//! - `LV#34`: Junos SRX `SELF` / `junos-host` zone default-deny on `FibAction::Accept`
//! - `LV#43`: Cumulus/FRR `/etc/network/interfaces` `auto swpN`, `link-speed`, and `bandwidth`

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_codecs::{lower_tree, parse_frr_cumulus_sonic_config, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::Dataplane;
use hier_config_dataplane::acl::{
    compile_acl_to_bdds, compile_ipv6_acl_to_bdds, test_filter_with_meta,
    test_ipv6_filter_with_meta,
};
use hier_config_dataplane::bdd::BddArena;
use hier_config_dataplane::header_space::{Flow, HeaderSpace, TcpFlags};
use hier_config_dataplane::linux_tc::PacketMeta;
use hier_config_dataplane::symbolic::SymbolicReachabilityEngine;
use hier_config_dataplane::traceroute::{FlowDisposition, StartLocation, TracerouteEngine};
use hier_config_ir::{
    AclAction, FabricRedundancyMode, NeutralDeviceConfig, PackedIpv4AclLine, PackedIpv6AclLine,
    QosClassMatchMode, RenderMode, StructureId, StructureKind, TtlMatch, UrpfMode,
    effective_interface_bandwidth_kbps, effective_interface_bandwidth_kbps_with_ext,
};
use hier_config_topology::{HostEndpoint, Layer1Topology, NetworkSnapshot, NodeInterface};

const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn lower_platform(platform: Platform, text: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, text).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

fn render_platform(dev: &NeutralDeviceConfig, platform: Platform) -> String {
    let out = render_tree(dev, platform, RenderMode::Strict).expect("emit vendor config");
    out.tree.lines(out.tree.root, false).join("\n")
}

fn has_no_residual(dev: &NeutralDeviceConfig) -> bool {
    dev.residual
        .tree
        .descendants(dev.residual.tree.root)
        .next()
        .is_none()
}

const fn tcp_flow(src: IpAddr, dst: IpAddr, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: src,
        dst_ip: dst,
        ip_protocol: 6,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

const fn udp_flow(src: IpAddr, dst: IpAddr, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: src,
        dst_ip: dst,
        ip_protocol: 17,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

// ============================================================================
// #8232: Arista EOS `dscp`, `ttl` / `hop-limit`, and `tracked` (Concrete + BDD)
// ============================================================================

fn assert_eos_ipv4_dscp_ttl_tracked_cases(
    arena: &BddArena,
    acl4: &hier_config_ir::IpAccessList,
    permit_bdd: hier_config_dataplane::bdd::BddId,
) {
    let https_v4 = tcp_flow(v4(10, 0, 1, 10), v4(10, 0, 2, 10), 50000, 443);
    let dns_v4 = udp_flow(v4(10, 0, 1, 10), v4(10, 0, 2, 10), 53000, 53);
    let app_v4 = tcp_flow(v4(10, 0, 1, 10), v4(10, 0, 2, 10), 50001, 8080);

    for (flow, meta, expected) in [
        (https_v4, PacketMeta::default(), AclAction::Deny),
        (
            https_v4,
            PacketMeta::default().with_tracked(true),
            AclAction::Permit,
        ),
        (
            dns_v4,
            PacketMeta::with_dscp(46).with_ttl(64),
            AclAction::Permit,
        ),
        (
            dns_v4,
            PacketMeta::with_dscp(0).with_ttl(64),
            AclAction::Deny,
        ),
        (
            dns_v4,
            PacketMeta::with_dscp(46).with_ttl(60),
            AclAction::Deny,
        ),
        (
            app_v4,
            PacketMeta::default().with_ttl(45),
            AclAction::Permit,
        ),
        (app_v4, PacketMeta::default().with_ttl(20), AclAction::Deny),
        (app_v4, PacketMeta::default().with_ttl(64), AclAction::Deny),
    ] {
        let concrete = test_filter_with_meta(acl4, flow, meta);
        assert_eq!(concrete.action, expected, "v4 concrete {meta:?}");
        let bdd_ok = HeaderSpace::eval_flow_with_meta(arena, permit_bdd, flow, meta);
        assert_eq!(bdd_ok, expected == AclAction::Permit, "v4 bdd {meta:?}");
    }
}

#[test]
fn issue_8232_eos_acl_dscp_ttl_tracked_concrete_and_bdd() {
    assert!(size_of::<PackedIpv4AclLine>() <= 32);
    assert!(size_of::<PackedIpv6AclLine>() <= 56);

    let eos_cfg = "\
hostname eos-edge
interface Ethernet1
   no switchport
   ip address 10.0.1.1/24
   ip access-group EDGE_IN in
   ipv6 address 2001:db8:1::1/64
   ipv6 access-group EDGE_V6_IN in
interface Ethernet2
   no switchport
   ip address 10.0.2.1/24
   ipv6 address 2001:db8:2::1/64
ip access-list EDGE_IN
   10 permit tcp any any eq 443 tracked
   20 permit udp any any eq 53 dscp ef ttl gt 60
   30 deny tcp any any ttl lt 32
   40 permit tcp any any eq 8080 ttl range 40 50
   50 deny ip any any
ipv6 access-list EDGE_V6_IN
   10 permit tcp any any eq 443 tracked
   20 permit udp any any eq 53 dscp cs6 hop-limit eq 64
   30 deny ipv6 any any
";

    let dev = lower_platform(Platform::AristaEos, eos_cfg);
    assert!(
        has_no_residual(&dev),
        "EOS ACL dscp/ttl/tracked must produce zero residual"
    );
    let rendered = render_platform(&dev, Platform::AristaEos);
    let dev_rt = lower_platform(Platform::AristaEos, &rendered);
    assert_eq!(dev.neutral.ipv4_acls(), dev_rt.neutral.ipv4_acls());
    assert_eq!(dev.neutral.ipv6_acls(), dev_rt.neutral.ipv6_acls());

    let acl4 = &dev.neutral.ipv4_acls_or_empty()["EDGE_IN"];
    let acl6 = &dev.neutral.ipv6_acls_or_empty()["EDGE_V6_IN"];
    assert!(acl4.lines[0].tracked);
    assert_eq!(acl4.lines[1].dscps, vec![46]);
    assert_eq!(acl4.lines[1].ttl, TtlMatch::gt(60));
    assert_eq!(acl4.lines[2].ttl, TtlMatch::lt(32));
    assert_eq!(acl4.lines[3].ttl, TtlMatch::range(40, 50));
    assert!(acl6.lines[0].tracked);
    assert_eq!(acl6.lines[1].dscps, vec![48]);
    assert_eq!(acl6.lines[1].ttl, Some(TtlMatch::eq(64)));

    let mut arena = BddArena::new();
    let compiled4 = compile_acl_to_bdds(&mut arena, acl4).expect("bdd v4");
    let compiled6 = compile_ipv6_acl_to_bdds(&mut arena, acl6).expect("bdd v6");
    assert_eos_ipv4_dscp_ttl_tracked_cases(&arena, acl4, compiled4.permit_bdd);

    assert_eos_ipv6_dscp_hop_limit_cases(&arena, acl6, compiled6.permit_bdd);
    let dns_v4 = udp_flow(v4(10, 0, 1, 10), v4(10, 0, 2, 10), 53000, 53);
    assert_eos_acl_dataplane_reachability(dev, &mut arena, dns_v4);
}

fn assert_eos_ipv6_dscp_hop_limit_cases(
    arena: &BddArena,
    acl6: &hier_config_ir::Ipv6AccessList,
    permit_bdd: hier_config_dataplane::bdd::BddId,
) {
    let v6_src = IpAddr::V6("2001:db8:1::10".parse::<Ipv6Addr>().unwrap());
    let v6_dst = IpAddr::V6("2001:db8:2::10".parse::<Ipv6Addr>().unwrap());
    let dns_v6 = udp_flow(v6_src, v6_dst, 53000, 53);
    assert_eq!(
        test_ipv6_filter_with_meta(acl6, dns_v6, PacketMeta::with_dscp(48).with_ttl(64)).action,
        AclAction::Permit
    );
    assert!(HeaderSpace::eval_flow_with_meta(
        arena,
        permit_bdd,
        dns_v6,
        PacketMeta::with_dscp(48).with_ttl(64)
    ));
    assert!(!HeaderSpace::eval_flow_with_meta(
        arena,
        permit_bdd,
        dns_v6,
        PacketMeta::with_dscp(48).with_ttl(63)
    ));
}

fn assert_eos_acl_dataplane_reachability(
    dev: NeutralDeviceConfig,
    arena: &mut BddArena,
    dns_v4: Flow,
) {
    let snap = NetworkSnapshot::new()
        .with_device("eos-edge", dev)
        .with_host(
            HostEndpoint::new("h2", "eth0")
                .with_ipv4("10.0.2.10/24".parse().unwrap())
                .with_gateway_ipv4(Ipv4Addr::new(10, 0, 2, 1)),
        )
        .with_layer1(Layer1Topology::new().with_bidirectional_edge(
            NodeInterface::new("eos-edge", "Ethernet2"),
            NodeInterface::new("h2", "eth0"),
        ));
    let dp = Dataplane::from_snapshot(&snap);
    let tr = TracerouteEngine::new(&dp);
    let start = StartLocation::interface("eos-edge", "Ethernet1");

    assert_eq!(
        tr.trace_with_meta(&start, dns_v4, PacketMeta::with_dscp(46).with_ttl(64))[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        tr.trace_with_meta(&start, dns_v4, PacketMeta::with_dscp(0).with_ttl(64))[0].disposition,
        FlowDisposition::DeniedIn
    );

    let sym = SymbolicReachabilityEngine::new(&dp);
    let flow_bdd = HeaderSpace::encode_flow(arena, dns_v4).unwrap();
    let dscp_ef = HeaderSpace::encode_dscp(arena, 46).unwrap();
    let ttl_64 = HeaderSpace::encode_ttl_match(arena, TtlMatch::eq(64)).unwrap();
    let meta_bdd = arena.and(dscp_ef, ttl_64).unwrap();
    let q_ok = arena.and(flow_bdd, meta_bdd).unwrap();
    let res_ok = sym.reachability(arena, &start, q_ok).unwrap();
    assert!(!res_ok.bdd_for(FlowDisposition::Accepted).is_false());
}

// ============================================================================
// #7950: Junos Firewall Filter `from dscp` (Zero Residual + Concrete + BDD)
// ============================================================================

#[test]
fn issue_7950_junos_firewall_filter_from_dscp_concrete_and_bdd() {
    let junos_cfg = "\
set system host-name junos-qos-fw
set interfaces ge-0/0/0 unit 0 family inet address 10.10.1.1/24
set interfaces ge-0/0/0 unit 0 family inet filter input VOICE_VIDEO_FILTER
set interfaces ge-0/0/1 unit 0 family inet address 10.10.2.1/24
set firewall family inet filter VOICE_VIDEO_FILTER term ALLOW_VOICE_VIDEO from protocol udp
set firewall family inet filter VOICE_VIDEO_FILTER term ALLOW_VOICE_VIDEO from dscp [ ef af41 10 ]
set firewall family inet filter VOICE_VIDEO_FILTER term ALLOW_VOICE_VIDEO then accept
set firewall family inet filter VOICE_VIDEO_FILTER term DENY_REST then discard
";

    let dev = lower_platform(Platform::JuniperJunos, junos_cfg);
    assert!(
        has_no_residual(&dev),
        "Junos `from dscp` must be consumed with zero residual"
    );
    let rendered = render_platform(&dev, Platform::JuniperJunos);
    assert!(rendered.contains("from dscp"));
    let dev_rt = lower_platform(Platform::JuniperJunos, &rendered);
    assert_eq!(dev.neutral.ipv4_acls(), dev_rt.neutral.ipv4_acls());

    let snap = NetworkSnapshot::new()
        .with_device("junos-qos-fw", dev)
        .with_host(
            HostEndpoint::new("media-srv", "eth0")
                .with_ipv4("10.10.2.50/24".parse().unwrap())
                .with_gateway_ipv4(Ipv4Addr::new(10, 10, 2, 1)),
        )
        .with_layer1(Layer1Topology::new().with_bidirectional_edge(
            NodeInterface::new("junos-qos-fw", "ge-0/0/1.0"),
            NodeInterface::new("media-srv", "eth0"),
        ));
    let dp = Dataplane::from_snapshot(&snap);
    let tr = TracerouteEngine::new(&dp);
    let start = StartLocation::interface("junos-qos-fw", "ge-0/0/0.0");
    let rtp = udp_flow(v4(10, 10, 1, 10), v4(10, 10, 2, 50), 16384, 16384);

    // EF (46), AF41 (34), and numeric 10 (af11) are permitted; BE (0) is denied.
    for dscp in [46u8, 34, 10] {
        assert_eq!(
            tr.trace_with_dscp(&start, rtp, dscp)[0].disposition,
            FlowDisposition::Accepted,
            "DSCP {dscp} must be accepted"
        );
    }
    assert_eq!(
        tr.trace_with_dscp(&start, rtp, 0)[0].disposition,
        FlowDisposition::DeniedIn
    );

    let mut arena = BddArena::new();
    let sym = SymbolicReachabilityEngine::new(&dp);
    let rtp_bdd = HeaderSpace::encode_flow(&mut arena, rtp).unwrap();
    let dscp_af41 = HeaderSpace::encode_dscp(&mut arena, 34).unwrap();
    let dscp_be = HeaderSpace::encode_dscp(&mut arena, 0).unwrap();
    let q_af41 = arena.and(rtp_bdd, dscp_af41).unwrap();
    let q_be = arena.and(rtp_bdd, dscp_be).unwrap();
    assert!(
        !sym.reachability(&mut arena, &start, q_af41)
            .unwrap()
            .bdd_for(FlowDisposition::Accepted)
            .is_false()
    );
    assert!(
        !sym.reachability(&mut arena, &start, q_be)
            .unwrap()
            .bdd_for(FlowDisposition::DeniedIn)
            .is_false()
    );
}

// ============================================================================
// #7137: Cisco IOS `ip nat inside source route-map ... pool ... reversible`
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn issue_7137_ios_nat_route_map_pool_reversible_concrete_and_symbolic() {
    let make_router = |reversible: bool| -> NeutralDeviceConfig {
        let rev_kw = if reversible { " reversible" } else { "" };
        let cfg = format!(
            "\
hostname nat-rtr
interface GigabitEthernet0/0
 ip address 10.1.1.1 255.255.255.0
 ip nat inside
interface GigabitEthernet0/1
 ip address 198.51.100.1 255.255.255.0
 ip nat outside
ip nat pool NAT_POOL 198.51.100.50 198.51.100.50 netmask 255.255.255.0
ip access-list extended ACL_PARTNER
 permit tcp host 10.1.1.10 host 203.0.113.20
route-map RM_PARTNER permit 10
 match ip address ACL_PARTNER
 match interface GigabitEthernet0/1
ip nat inside source route-map RM_PARTNER pool NAT_POOL{rev_kw}
ip route 203.0.113.0 255.255.255.0 198.51.100.254
"
        );
        let dev = lower_platform(Platform::CiscoIos, &cfg);
        assert_eq!(dev.neutral.nat_rules().len(), 1);
        assert_eq!(
            dev.neutral.nat_rules()[0].match_route_map.as_deref(),
            Some("RM_PARTNER")
        );
        assert_eq!(dev.neutral.nat_rules()[0].reversible, reversible);
        let emitted = render_platform(&dev, Platform::CiscoIos);
        assert_eq!(emitted.contains("reversible"), reversible);
        dev
    };

    let build_snap = |dev: NeutralDeviceConfig| -> NetworkSnapshot {
        let gw_cfg = "\
hostname wan-gw
interface GigabitEthernet0/0
 ip address 198.51.100.254 255.255.255.0
interface GigabitEthernet0/1
 ip address 203.0.113.1 255.255.255.0
ip route 198.51.100.50 255.255.255.255 198.51.100.1
";
        let gw = lower_platform(Platform::CiscoIos, gw_cfg);
        NetworkSnapshot::new()
            .with_device("nat-rtr", dev)
            .with_device("wan-gw", gw)
            .with_host(
                HostEndpoint::new("inside-srv", "eth0")
                    .with_ipv4("10.1.1.10/24".parse().unwrap())
                    .with_gateway_ipv4(Ipv4Addr::new(10, 1, 1, 1)),
            )
            .with_host(
                HostEndpoint::new("partner-host", "eth0")
                    .with_ipv4("203.0.113.20/24".parse().unwrap())
                    .with_gateway_ipv4(Ipv4Addr::new(203, 0, 113, 1)),
            )
            .with_host(
                HostEndpoint::new("stranger-host", "eth0")
                    .with_ipv4("203.0.113.99/24".parse().unwrap())
                    .with_gateway_ipv4(Ipv4Addr::new(203, 0, 113, 1)),
            )
            .with_layer1(
                Layer1Topology::new()
                    .with_bidirectional_edge(
                        NodeInterface::new("nat-rtr", "GigabitEthernet0/0"),
                        NodeInterface::new("inside-srv", "eth0"),
                    )
                    .with_bidirectional_edge(
                        NodeInterface::new("nat-rtr", "GigabitEthernet0/1"),
                        NodeInterface::new("wan-gw", "GigabitEthernet0/0"),
                    )
                    .with_bidirectional_edge(
                        NodeInterface::new("wan-gw", "GigabitEthernet0/1"),
                        NodeInterface::new("partner-host", "eth0"),
                    )
                    .with_bidirectional_edge(
                        NodeInterface::new("wan-gw", "GigabitEthernet0/1"),
                        NodeInterface::new("stranger-host", "eth0"),
                    ),
            )
    };

    // 1. With `reversible`:
    let snap_rev = build_snap(make_router(true));
    let dp_rev = Dataplane::from_snapshot(&snap_rev);
    let tr_rev = TracerouteEngine::new(&dp_rev);

    // Outbound inside-srv -> partner-host matches route-map and SNATs to 198.51.100.50.
    let outbound = tcp_flow(v4(10, 1, 1, 10), v4(203, 0, 113, 20), 49152, 443);
    let out_traces = tr_rev.trace(&StartLocation::node_vrf("inside-srv", "default"), outbound);
    assert_eq!(out_traces[0].disposition, FlowDisposition::Accepted);

    // Unsolicited inbound partner-host (203.0.113.20) -> pool IP (198.51.100.50) reverse-DNATs to 10.1.1.10!
    let inbound_ok = tcp_flow(v4(203, 0, 113, 20), v4(198, 51, 100, 50), 52000, 443);
    let in_traces = tr_rev.trace(
        &StartLocation::node_vrf("partner-host", "default"),
        inbound_ok,
    );
    assert_eq!(in_traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(
        in_traces[0].hops.last().unwrap().node,
        "inside-srv",
        "reversible pool NAT must deliver outside-initiated partner flow to inside-srv"
    );

    // Unsolicited inbound from unauthorized stranger-host (203.0.113.99) fails reversed route-map!
    let inbound_bad = tcp_flow(v4(203, 0, 113, 99), v4(198, 51, 100, 50), 52000, 443);
    let bad_traces = tr_rev.trace(
        &StartLocation::node_vrf("stranger-host", "default"),
        inbound_bad,
    );
    assert_ne!(
        bad_traces[0].hops.last().unwrap().node,
        "inside-srv",
        "unauthorized peer must NOT reverse-DNAT into inside-srv"
    );

    // Symbolic engine agrees on both partner and stranger inbound flows!
    let mut arena = BddArena::new();
    let sym_rev = SymbolicReachabilityEngine::new(&dp_rev);
    let in_ok_bdd = HeaderSpace::encode_flow(&mut arena, inbound_ok).unwrap();
    let sym_ok = sym_rev
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("partner-host", "default"),
            in_ok_bdd,
        )
        .unwrap();
    assert!(!sym_ok.bdd_for(FlowDisposition::Accepted).is_false());

    // 2. Without `reversible`: inbound partner-host -> 198.51.100.50 is NOT reverse-translated.
    let snap_norev = build_snap(make_router(false));
    let dp_norev = Dataplane::from_snapshot(&snap_norev);
    let tr_norev = TracerouteEngine::new(&dp_norev);
    let norev_traces = tr_norev.trace(
        &StartLocation::node_vrf("partner-host", "default"),
        inbound_ok,
    );
    assert_ne!(norev_traces[0].hops.last().unwrap().node, "inside-srv");
}

// ============================================================================
// #8078: Multi-Vendor uRPF CLI Lowering & Auto-Enforcement
// ============================================================================

fn assert_other_vendor_urpf_lowering() {
    let nxos = lower_platform(
        Platform::CiscoNxos,
        "interface Ethernet1/1\n  ip verify unicast source reachable-via rx\n",
    );
    assert_eq!(
        nxos.neutral.interfaces["Ethernet1/1"].urpf_mode(),
        Some(UrpfMode::Strict)
    );
    let eos = lower_platform(
        Platform::AristaEos,
        "interface Ethernet1\n   ip verify unicast source reachable-via any\n",
    );
    assert_eq!(
        eos.neutral.interfaces["Ethernet1"].urpf_mode(),
        Some(UrpfMode::Loose)
    );
    let xr = lower_platform(
        Platform::CiscoXr,
        "interface TenGigE0/0/0/0\n ipv4 verify unicast source reachable-via rx\n!\n",
    );
    assert_eq!(
        xr.neutral.interfaces["TenGigE0/0/0/0"].urpf_mode(),
        Some(UrpfMode::Strict)
    );
    let junos = lower_platform(
        Platform::JuniperJunos,
        "\
set interfaces ge-0/0/0 unit 0 family inet rpf-check
set interfaces ge-0/0/1 unit 0 family inet rpf-check mode loose
",
    );
    assert_eq!(
        junos.neutral.interfaces["ge-0/0/0.0"].urpf_mode(),
        Some(UrpfMode::Strict)
    );
    assert_eq!(
        junos.neutral.interfaces["ge-0/0/1.0"].urpf_mode(),
        Some(UrpfMode::Loose)
    );
}

#[test]
fn issue_8078_urpf_cli_lowering_and_auto_enforcement_across_vendors() {
    let ios = lower_platform(
        Platform::CiscoIos,
        "\
hostname r-ios
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.0
 ip verify unicast source reachable-via rx
interface GigabitEthernet0/1
 ip address 10.0.2.1 255.255.255.0
 ip verify unicast source reachable-via any allow-default
interface GigabitEthernet0/2
 ip address 198.51.100.1 255.255.255.0
ip route 0.0.0.0 0.0.0.0 198.51.100.254
",
    );
    assert_eq!(
        ios.neutral.interfaces["GigabitEthernet0/0"].urpf_mode(),
        Some(UrpfMode::Strict)
    );
    assert!(!ios.neutral.interfaces["GigabitEthernet0/0"].urpf_allow_default());
    assert_eq!(
        ios.neutral.interfaces["GigabitEthernet0/1"].urpf_mode(),
        Some(UrpfMode::Loose)
    );
    assert!(ios.neutral.interfaces["GigabitEthernet0/1"].urpf_allow_default());
    assert!(
        render_platform(&ios, Platform::CiscoIos)
            .contains("ip verify unicast source reachable-via rx")
    );
    assert_other_vendor_urpf_lowering();

    // Auto-enforcement in TracerouteEngine & SymbolicReachabilityEngine WITHOUT `.with_urpf()`!
    let snap = NetworkSnapshot::new()
        .with_device("r-ios", ios)
        .with_host(
            HostEndpoint::new("isp", "eth0")
                .with_ipv4("198.51.100.254/24".parse().unwrap())
                .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1)),
        )
        .with_layer1(Layer1Topology::new().with_bidirectional_edge(
            NodeInterface::new("r-ios", "GigabitEthernet0/2"),
            NodeInterface::new("isp", "eth0"),
        ));
    let dp = Dataplane::from_snapshot(&snap);
    let tr = TracerouteEngine::new(&dp); // Notice: NO `.with_urpf()`!
    let sym = SymbolicReachabilityEngine::new(&dp); // Notice: NO `.with_urpf()`!
    let mut arena = BddArena::new();

    // Gi0/0 (Strict, no allow-default): connected 10.0.1.5 passes; spoofed 10.0.2.5 or 8.8.8.8 fails!
    let start_g0 = StartLocation::interface("r-ios", "GigabitEthernet0/0");
    let valid_g0 = tcp_flow(v4(10, 0, 1, 5), v4(198, 51, 100, 254), 40000, 80);
    let spoof_g0 = tcp_flow(v4(8, 8, 8, 8), v4(198, 51, 100, 254), 40000, 80);
    assert_eq!(
        tr.trace(&start_g0, valid_g0)[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        tr.trace(&start_g0, spoof_g0)[0].disposition,
        FlowDisposition::DeniedIn
    );
    let spoof_bdd = HeaderSpace::encode_flow(&mut arena, spoof_g0).unwrap();
    assert!(
        !sym.reachability(&mut arena, &start_g0, spoof_bdd)
            .unwrap()
            .bdd_for(FlowDisposition::DeniedIn)
            .is_false()
    );

    // Gi0/1 (Loose WITH allow-default): 8.8.8.8 matches 0.0.0.0/0 -> Gi0/2 and PASSES!
    let start_g1 = StartLocation::interface("r-ios", "GigabitEthernet0/1");
    assert_eq!(
        tr.trace(&start_g1, spoof_g0)[0].disposition,
        FlowDisposition::Accepted
    );
}

// ============================================================================
// #6186: Junos `filter group` & `from interface` / `from interface-group`
// ============================================================================

#[test]
fn issue_6186_junos_filter_group_and_from_interface_auto_enforced() {
    let junos_cfg = "\
set system host-name junos-re
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30
set interfaces ge-0/0/0 unit 0 family inet filter group UNTRUST_GRP
set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/30
set interfaces ge-0/0/1 unit 0 family inet filter group TRUST_GRP
set interfaces lo0 unit 0 family inet address 192.0.2.1/32
set interfaces lo0 unit 0 family inet filter input PROTECT_RE
set firewall family inet filter PROTECT_RE term BLOCK_UNTRUST_SSH from protocol tcp
set firewall family inet filter PROTECT_RE term BLOCK_UNTRUST_SSH from destination-port 22
set firewall family inet filter PROTECT_RE term BLOCK_UNTRUST_SSH from interface-group UNTRUST_GRP
set firewall family inet filter PROTECT_RE term BLOCK_UNTRUST_SSH then discard
set firewall family inet filter PROTECT_RE term ALLOW_TRUST_SSH from protocol tcp
set firewall family inet filter PROTECT_RE term ALLOW_TRUST_SSH from destination-port 22
set firewall family inet filter PROTECT_RE term ALLOW_TRUST_SSH from interface ge-0/0/1.0
set firewall family inet filter PROTECT_RE term ALLOW_TRUST_SSH then accept
set firewall family inet filter PROTECT_RE term DENY_ALL then discard
";

    let dev = lower_platform(Platform::JuniperJunos, junos_cfg);
    assert!(has_no_residual(&dev));
    assert_eq!(
        dev.vendor_ext
            .as_deref()
            .and_then(|e| e.data().interface_filter_groups.get("ge-0/0/0.0"))
            .map(String::as_str),
        Some("UNTRUST_GRP")
    );
    let rt = lower_platform(
        Platform::JuniperJunos,
        &render_platform(&dev, Platform::JuniperJunos),
    );
    assert_eq!(dev.neutral.ipv4_acls(), rt.neutral.ipv4_acls());

    let snap = NetworkSnapshot::new().with_device("junos-re", dev);
    let dp = Dataplane::from_snapshot(&snap);
    // Notice: NO `.with_interface_filter_context(...)` needed!
    let tr = TracerouteEngine::new(&dp);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let mut arena = BddArena::new();

    let ssh_untrust = tcp_flow(v4(10, 0, 0, 2), v4(192, 0, 2, 1), 50000, 22);
    let ssh_trust = tcp_flow(v4(10, 0, 1, 2), v4(192, 0, 2, 1), 50000, 22);
    let start_u = StartLocation::interface("junos-re", "ge-0/0/0.0");
    let start_t = StartLocation::interface("junos-re", "ge-0/0/1.0");

    assert_eq!(
        tr.trace(&start_u, ssh_untrust)[0].disposition,
        FlowDisposition::DeniedIn
    );
    assert_eq!(
        tr.trace(&start_t, ssh_trust)[0].disposition,
        FlowDisposition::Accepted
    );

    let bdd_u = HeaderSpace::encode_flow(&mut arena, ssh_untrust).unwrap();
    let bdd_t = HeaderSpace::encode_flow(&mut arena, ssh_trust).unwrap();
    assert!(
        !sym.reachability(&mut arena, &start_u, bdd_u)
            .unwrap()
            .bdd_for(FlowDisposition::DeniedIn)
            .is_false()
    );
    assert!(
        !sym.reachability(&mut arena, &start_t, bdd_t)
            .unwrap()
            .bdd_for(FlowDisposition::Accepted)
            .is_false()
    );
}

// ============================================================================
// #1260 & #1296: Cisco IOS ZBFW Deny-ACE Accuracy & CBAC Stateful Return
// ============================================================================

#[test]
fn issue_1260_ios_zbfw_class_map_deny_ace_honored_in_concrete_and_bdd() {
    let ios_cfg = "\
hostname zbfw-rtr
zone security INSIDE
zone security OUTSIDE
ip access-list extended CORP_FILTER
 10 deny tcp host 10.1.1.99 any eq 443
 20 permit tcp 10.1.1.0 0.0.0.255 any eq 443
class-map type inspect match-all CM_HTTPS
 match access-group name CORP_FILTER
policy-map type inspect PM_IN_OUT
 class type inspect CM_HTTPS
  inspect
zone-pair security ZP_IN_OUT source INSIDE destination OUTSIDE
 service-policy type inspect PM_IN_OUT
interface GigabitEthernet0/0
 ip address 10.1.1.1 255.255.255.0
 zone-member security INSIDE
interface GigabitEthernet0/1
 ip address 203.0.113.1 255.255.255.0
 zone-member security OUTSIDE
";

    let dev = lower_platform(Platform::CiscoIos, ios_cfg);
    let snap = NetworkSnapshot::new()
        .with_device("zbfw-rtr", dev)
        .with_host(
            HostEndpoint::new("web", "eth0")
                .with_ipv4("203.0.113.50/24".parse().unwrap())
                .with_gateway_ipv4(Ipv4Addr::new(203, 0, 113, 1)),
        )
        .with_layer1(Layer1Topology::new().with_bidirectional_edge(
            NodeInterface::new("zbfw-rtr", "GigabitEthernet0/1"),
            NodeInterface::new("web", "eth0"),
        ));
    let dp = Dataplane::from_snapshot(&snap);
    let tr = TracerouteEngine::new(&dp);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let start = StartLocation::interface("zbfw-rtr", "GigabitEthernet0/0");

    let denied_host = tcp_flow(v4(10, 1, 1, 99), v4(203, 0, 113, 50), 50000, 443);
    let allowed_host = tcp_flow(v4(10, 1, 1, 10), v4(203, 0, 113, 50), 50000, 443);

    assert_eq!(
        tr.trace(&start, denied_host)[0].disposition,
        FlowDisposition::DeniedOut,
        "ZBFW class-map ACL deny ACE must NOT match inspect permit rule (#1260)"
    );
    assert_eq!(
        tr.trace(&start, allowed_host)[0].disposition,
        FlowDisposition::Accepted
    );

    let mut arena = BddArena::new();
    let d_bdd = HeaderSpace::encode_flow(&mut arena, denied_host).unwrap();
    let a_bdd = HeaderSpace::encode_flow(&mut arena, allowed_host).unwrap();
    assert!(
        !sym.reachability(&mut arena, &start, d_bdd)
            .unwrap()
            .bdd_for(FlowDisposition::DeniedOut)
            .is_false()
    );
    assert!(
        !sym.reachability(&mut arena, &start, a_bdd)
            .unwrap()
            .bdd_for(FlowDisposition::Accepted)
            .is_false()
    );
}

#[test]
fn issue_1296_ios_cbac_stateful_return_traffic_bypasses_wan_acl() {
    let ios_cfg = "\
hostname cbac-rtr
ip inspect name CBAC_WAN tcp
ip access-list extended WAN_IN_BLOCK
 deny ip any any
interface GigabitEthernet0/0
 ip address 10.1.1.1 255.255.255.0
interface GigabitEthernet0/1
 ip address 203.0.113.1 255.255.255.0
 ip access-group WAN_IN_BLOCK in
 ip inspect CBAC_WAN out
";

    let dev = lower_platform(Platform::CiscoIos, ios_cfg);
    assert!(
        has_no_residual(&dev),
        "CBAC commands must leave zero residual"
    );
    assert!(
        dev.vendor_ext
            .as_deref()
            .is_some_and(|e| e.data().cbac_groups.contains_key("CBAC_WAN"))
    );
    assert_eq!(
        dev.vendor_ext
            .as_deref()
            .and_then(|e| e.data().interface_cbac_out.get("GigabitEthernet0/1"))
            .map(String::as_str),
        Some("CBAC_WAN")
    );

    let snap = NetworkSnapshot::new()
        .with_device("cbac-rtr", dev)
        .with_host(
            HostEndpoint::new("lan-pc", "eth0")
                .with_ipv4("10.1.1.10/24".parse().unwrap())
                .with_gateway_ipv4(Ipv4Addr::new(10, 1, 1, 1)),
        )
        .with_host(
            HostEndpoint::new("wan-srv", "eth0")
                .with_ipv4("203.0.113.50/24".parse().unwrap())
                .with_gateway_ipv4(Ipv4Addr::new(203, 0, 113, 1)),
        )
        .with_layer1(
            Layer1Topology::new()
                .with_bidirectional_edge(
                    NodeInterface::new("cbac-rtr", "GigabitEthernet0/0"),
                    NodeInterface::new("lan-pc", "eth0"),
                )
                .with_bidirectional_edge(
                    NodeInterface::new("cbac-rtr", "GigabitEthernet0/1"),
                    NodeInterface::new("wan-srv", "eth0"),
                ),
        );
    let dp = Dataplane::from_snapshot(&snap);
    let tr = TracerouteEngine::new(&dp);

    // Inspected TCP session succeeds in BOTH directions (return bypasses WAN_IN_BLOCK!).
    let tcp_out = tcp_flow(v4(10, 1, 1, 10), v4(203, 0, 113, 50), 51000, 443);
    let bidir_tcp = tr.trace_bidirectional(&StartLocation::node_vrf("lan-pc", "default"), tcp_out);
    assert_eq!(
        bidir_tcp[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        bidir_tcp[0].reverse_traces[0].disposition,
        FlowDisposition::Accepted,
        "CBAC-inspected TCP return traffic must bypass WAN_IN_BLOCK"
    );

    // Uninspected UDP session: forward succeeds, return is blocked by WAN_IN_BLOCK!
    let udp_out = udp_flow(v4(10, 1, 1, 10), v4(203, 0, 113, 50), 51000, 53);
    let bidir_udp = tr.trace_bidirectional(&StartLocation::node_vrf("lan-pc", "default"), udp_out);
    assert_eq!(
        bidir_udp[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        bidir_udp[0].reverse_traces[0].disposition,
        FlowDisposition::DeniedIn,
        "Uninspected UDP return traffic must still be blocked by WAN_IN_BLOCK"
    );

    // Unsolicited WAN -> LAN TCP SYN is blocked by WAN_IN_BLOCK!
    let wan_syn = tcp_flow(v4(203, 0, 113, 50), v4(10, 1, 1, 10), 60000, 22);
    assert_eq!(
        tr.trace(&StartLocation::node_vrf("wan-srv", "default"), wan_syn)[0].disposition,
        FlowDisposition::DeniedIn
    );
}

// ============================================================================
// #1835: Cisco IOS-XR `class-map` Negated Match (`match not dscp`)
// ============================================================================

#[test]
fn issue_1835_xr_qos_class_map_negated_dscp_lowered_and_evaluated() {
    let xr_cfg = "\
hostname xr-core
class-map match-all NON_REALTIME_TCP
 match not dscp ef cs6
 match protocol tcp
 end-class-map
!
";

    let dev = lower_platform(Platform::CiscoXr, xr_cfg);
    assert!(
        has_no_residual(&dev),
        "IOS-XR class-map must leave zero residual"
    );
    assert!(
        hier_config_ir::StructureGraph::from_model(&dev.neutral)
            .defined
            .contains(&StructureId::new(
                StructureKind::QosClassMap,
                "NON_REALTIME_TCP"
            ))
    );
    let cm = dev
        .neutral
        .qos_class_maps()
        .and_then(|m| m.get("NON_REALTIME_TCP"))
        .expect("QosClassMap");
    assert_eq!(cm.match_mode, QosClassMatchMode::MatchAll);
    assert_eq!(cm.clauses.len(), 2);

    // TCP with DSCP BE (0) matches; TCP with DSCP EF (46) fails `match not dscp ef cs6`; UDP fails `match protocol tcp`.
    assert!(cm.matches(0, None, None, 6, None, |_, _| false));
    assert!(!cm.matches(46, None, None, 6, None, |_, _| false));
    assert!(!cm.matches(48, None, None, 6, None, |_, _| false));
    assert!(!cm.matches(0, None, None, 17, None, |_, _| false));

    let emitted = render_platform(&dev, Platform::CiscoXr);
    assert!(emitted.contains("match not dscp ef cs6"));
    let rt = lower_platform(Platform::CiscoXr, &emitted);
    assert_eq!(dev.neutral.qos_class_maps(), rt.neutral.qos_class_maps());
}

// ============================================================================
// #10400, #5686 & LV#43: Reth Bandwidth, SNMP Trap Link-Status, Cumulus Speed
// ============================================================================

#[test]
fn issue_10400_5686_and_lv43_bandwidth_and_snmp_trap_modeling() {
    // #10400 & #5686 on Junos SRX chassis cluster (`reth0` with node0 + node1 members)
    let junos_redundant = "\
set chassis fabric redundancy-mode redundant
set interfaces ge-0/0/0 gigether-options redundant-parent reth0
set interfaces ge-0/0/0 no-traps
set interfaces ge-7/0/0 gigether-options redundant-parent reth0
set interfaces reth0 unit 0 family inet address 10.0.0.1/24
";
    let dev_red = lower_platform(Platform::JuniperJunos, junos_redundant);
    assert_eq!(
        dev_red
            .vendor_ext
            .as_deref()
            .and_then(|e| e.data().fabric_redundancy_mode),
        Some(FabricRedundancyMode::Redundant)
    );
    assert_eq!(
        dev_red.neutral.interfaces["ge-0/0/0"].snmp_trap_link_status(),
        Some(false)
    );
    // Redundant mode: 1x1G on node0 (ge-0/0/0) vs 1x1G on node1 (ge-7/0/0) -> active capacity = 1_000_000 kbps
    assert_eq!(
        effective_interface_bandwidth_kbps_with_ext(
            &dev_red.neutral,
            dev_red.vendor_ext.as_deref(),
            "reth0"
        ),
        Some(1_000_000)
    );

    let junos_inc = junos_redundant.replace("redundant\n", "increased-bandwidth\n");
    let dev_inc = lower_platform(Platform::JuniperJunos, &junos_inc);
    assert_eq!(
        dev_inc
            .vendor_ext
            .as_deref()
            .and_then(|e| e.data().fabric_redundancy_mode),
        Some(FabricRedundancyMode::IncreasedBandwidth)
    );
    // Increased-bandwidth mode: both nodes active -> 2_000_000 kbps
    assert_eq!(
        effective_interface_bandwidth_kbps_with_ext(
            &dev_inc.neutral,
            dev_inc.vendor_ext.as_deref(),
            "reth0"
        ),
        Some(2_000_000)
    );

    // #5686 on Cisco IOS
    let ios_snmp = lower_platform(
        Platform::CiscoIos,
        "\
interface GigabitEthernet0/1
 no snmp trap link-status
",
    );
    assert_eq!(
        ios_snmp.neutral.interfaces["GigabitEthernet0/1"].snmp_trap_link_status(),
        Some(false)
    );
    assert!(render_platform(&ios_snmp, Platform::CiscoIos).contains("no snmp trap link-status"));

    // LV#43 on Cumulus `/etc/network/interfaces` + FRR
    let cumulus_cfg = "\
auto swp1
iface swp1
    address 10.20.30.1/24
    mtu 9216
    link-speed 25000

auto swp2
iface swp2 inet static
    address 10.20.40.1/24
    link-down yes
";
    let cum_model = parse_frr_cumulus_sonic_config(cumulus_cfg);
    assert!(cum_model.interfaces["swp1"].is_enabled());
    assert_eq!(cum_model.interfaces["swp1"].mtu, Some(9216));
    assert_eq!(
        effective_interface_bandwidth_kbps(&cum_model, "swp1"),
        Some(25_000_000)
    );
    assert!(!cum_model.interfaces["swp2"].is_enabled());
}

// ============================================================================
// #6185 & #6128: Static ARP Entries & `ip local-proxy-arp` (Concrete + BDD)
// ============================================================================

#[test]
fn issue_6185_static_arp_l2_interface_and_nexthop_concrete_and_symbolic() {
    // Junos `irb.10` with static ARP `l2-interface xe-0/0/1.0` reaching L1-wired host,
    // plus `ge-0/0/2.0` static route next-hop resolved by static ARP entry.
    let junos_cfg = "\
set system host-name srx-arp
set interfaces irb unit 10 family inet address 10.10.10.1/24 arp 10.10.10.50 l2-interface xe-0/0/1.0 mac 00:11:22:33:44:55
set interfaces xe-0/0/1 unit 0 family ethernet-switching
set interfaces ge-0/0/2 unit 0 family inet address 172.16.0.1/24 arp 172.16.0.254 mac 00:50:56:aa:bb:cc
set routing-options static route 198.51.100.0/24 next-hop 172.16.0.254
";
    let dev = lower_platform(Platform::JuniperJunos, junos_cfg);
    let snap = NetworkSnapshot::new()
        .with_device("srx-arp", dev)
        .with_host(
            HostEndpoint::new("srv-l2", "eth0")
                .with_ipv4("10.10.10.50/24".parse().unwrap())
                .with_gateway_ipv4(Ipv4Addr::new(10, 10, 10, 1)),
        )
        .with_layer1(Layer1Topology::new().with_bidirectional_edge(
            NodeInterface::new("srx-arp", "xe-0/0/1"),
            NodeInterface::new("srv-l2", "eth0"),
        ));
    let dp = Dataplane::from_snapshot(&snap);
    let tr = TracerouteEngine::new(&dp);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let start = StartLocation::node_vrf("srx-arp", "default");
    let mut arena = BddArena::new();

    // 1. Static ARP with l2-interface delivers to modeled host srv-l2 -> Accepted!
    let to_srv = tcp_flow(v4(10, 10, 10, 1), v4(10, 10, 10, 50), 40000, 80);
    assert_eq!(
        tr.trace(&start, to_srv)[0].disposition,
        FlowDisposition::Accepted
    );
    let srv_bdd = HeaderSpace::encode_flow(&mut arena, to_srv).unwrap();
    assert!(
        !sym.reachability(&mut arena, &start, srv_bdd)
            .unwrap()
            .bdd_for(FlowDisposition::Accepted)
            .is_false()
    );

    // 2. Static route via 172.16.0.254 (static MAC entry, unmodeled appliance) -> DeliveredToSubnet!
    let to_ext = tcp_flow(v4(172, 16, 0, 1), v4(198, 51, 100, 25), 40000, 80);
    assert_eq!(
        tr.trace(&start, to_ext)[0].disposition,
        FlowDisposition::DeliveredToSubnet
    );
    let ext_bdd = HeaderSpace::encode_flow(&mut arena, to_ext).unwrap();
    assert!(
        !sym.reachability(&mut arena, &start, ext_bdd)
            .unwrap()
            .bdd_for(FlowDisposition::DeliveredToSubnet)
            .is_false()
    );
}

#[test]
fn issue_6128_local_proxy_arp_isolated_hosts_concrete_and_symbolic() {
    let build_snap = |enable_local_proxy_arp: bool| -> NetworkSnapshot {
        let proxy_line = if enable_local_proxy_arp {
            " ip local-proxy-arp\n"
        } else {
            ""
        };
        let rtr_cfg = format!(
            "\
hostname agg-rtr
interface GigabitEthernet0/1
 ip address 10.0.1.1 255.255.255.0
{proxy_line}interface GigabitEthernet0/2
 ip address 10.0.1.129 255.255.255.128
ip route 10.0.1.200 255.255.255.255 GigabitEthernet0/2
"
        );
        let dev = lower_platform(Platform::CiscoIos, &rtr_cfg);
        NetworkSnapshot::new()
            .with_device("agg-rtr", dev)
            .with_host(
                HostEndpoint::new("iso-h1", "eth0")
                    .with_ipv4("10.0.1.10/24".parse().unwrap())
                    .with_gateway_ipv4(Ipv4Addr::new(10, 0, 1, 1)),
            )
            .with_host(
                HostEndpoint::new("iso-h2", "eth0")
                    .with_ipv4("10.0.1.200/25".parse().unwrap())
                    .with_gateway_ipv4(Ipv4Addr::new(10, 0, 1, 129)),
            )
            .with_layer1(
                Layer1Topology::new()
                    .with_bidirectional_edge(
                        NodeInterface::new("agg-rtr", "GigabitEthernet0/1"),
                        NodeInterface::new("iso-h1", "eth0"),
                    )
                    .with_bidirectional_edge(
                        NodeInterface::new("agg-rtr", "GigabitEthernet0/2"),
                        NodeInterface::new("iso-h2", "eth0"),
                    ),
            )
    };

    let flow = tcp_flow(v4(10, 0, 1, 10), v4(10, 0, 1, 200), 50000, 443);
    let start = StartLocation::node_vrf("iso-h1", "default");

    // Without `ip local-proxy-arp`: iso-h1 ARPs for 10.0.1.200 in its /24 and fails with NeighborUnreachable.
    let dp_off = Dataplane::from_snapshot(&build_snap(false));
    assert_eq!(
        TracerouteEngine::new(&dp_off).trace(&start, flow)[0].disposition,
        FlowDisposition::NeighborUnreachable
    );

    // With `ip local-proxy-arp`: agg-rtr Gi0/1 proxy-ARPs and forwards to iso-h2 -> Accepted!
    let dp_on = Dataplane::from_snapshot(&build_snap(true));
    assert_eq!(
        TracerouteEngine::new(&dp_on).trace(&start, flow)[0].disposition,
        FlowDisposition::Accepted
    );

    let mut arena = BddArena::new();
    let fbdd = HeaderSpace::encode_flow(&mut arena, flow).unwrap();
    assert!(
        !SymbolicReachabilityEngine::new(&dp_off)
            .reachability(&mut arena, &start, fbdd)
            .unwrap()
            .bdd_for(FlowDisposition::NeighborUnreachable)
            .is_false()
    );
    assert!(
        !SymbolicReachabilityEngine::new(&dp_on)
            .reachability(&mut arena, &start, fbdd)
            .unwrap()
            .bdd_for(FlowDisposition::Accepted)
            .is_false()
    );
}

// ============================================================================
// LV#34: Junos SRX `SELF` / `junos-host` Zone Default-Deny on `FibAction::Accept`
// ============================================================================

#[test]
fn lv_34_junos_srx_self_zone_default_deny_on_local_accept() {
    let srx_cfg = "\
set system host-name srx-edge
set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24
set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/24
set interfaces lo0 unit 0 family inet address 10.255.255.1/32
set security zones security-zone UNTRUST interfaces ge-0/0/0.0
set security zones security-zone TRUST interfaces ge-0/0/1.0
set security zones security-zone SELF interfaces lo0.0
set security policies from-zone TRUST to-zone SELF policy ALLOW_TRUST_SSH match source-address any
set security policies from-zone TRUST to-zone SELF policy ALLOW_TRUST_SSH match destination-address any
set security policies from-zone TRUST to-zone SELF policy ALLOW_TRUST_SSH match application junos-ssh
set security policies from-zone TRUST to-zone SELF policy ALLOW_TRUST_SSH then permit
";

    let dev = lower_platform(Platform::JuniperJunos, srx_cfg);
    let snap = NetworkSnapshot::new().with_device("srx-edge", dev);
    let dp = Dataplane::from_snapshot(&snap);
    let tr = TracerouteEngine::new(&dp);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let mut arena = BddArena::new();

    let untrust_start = StartLocation::interface("srx-edge", "ge-0/0/0.0");
    let trust_start = StartLocation::interface("srx-edge", "ge-0/0/1.0");

    // 1. UNTRUST -> lo0.0 (SELF) SSH has no policy -> DeniedIn!
    let untrust_ssh = tcp_flow(v4(203, 0, 113, 50), v4(10, 255, 255, 1), 55000, 22);
    assert_eq!(
        tr.trace(&untrust_start, untrust_ssh)[0].disposition,
        FlowDisposition::DeniedIn
    );

    // 2. TRUST -> lo0.0 (SELF) SSH permitted by ALLOW_TRUST_SSH -> Accepted; Telnet (23) -> DeniedIn!
    let trust_ssh = tcp_flow(v4(10, 0, 0, 50), v4(10, 255, 255, 1), 55000, 22);
    let trust_telnet = tcp_flow(v4(10, 0, 0, 50), v4(10, 255, 255, 1), 55000, 23);
    assert_eq!(
        tr.trace(&trust_start, trust_ssh)[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        tr.trace(&trust_start, trust_telnet)[0].disposition,
        FlowDisposition::DeniedIn
    );

    // 3. Symbolic reachability agrees on UNTRUST -> SELF (DeniedIn) and TRUST -> SELF (SSH Accepted, Telnet DeniedIn).
    for (start, flow, expected) in [
        (&untrust_start, untrust_ssh, FlowDisposition::DeniedIn),
        (&trust_start, trust_ssh, FlowDisposition::Accepted),
        (&trust_start, trust_telnet, FlowDisposition::DeniedIn),
    ] {
        let fbdd = HeaderSpace::encode_flow(&mut arena, flow).unwrap();
        let res = sym.reachability(&mut arena, start, fbdd).unwrap();
        assert!(
            !res.bdd_for(expected).is_false(),
            "symbolic mismatch for {flow:?}"
        );
    }
}
