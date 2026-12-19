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

use std::net::IpAddr;

use hier_config_codecs::parse_frr_cumulus_sonic_config;
use hier_config_core::Platform;
use hier_config_dataplane::Dataplane;
use hier_config_dataplane::acl::{
    compile_acl_to_bdds, compile_ipv6_acl_to_bdds, test_filter_with_meta,
    test_ipv6_filter_with_meta,
};
use hier_config_dataplane::bdd::BddArena;
use hier_config_dataplane::header_space::HeaderSpace;
use hier_config_dataplane::linux_tc::PacketMeta;
use hier_config_dataplane::symbolic::SymbolicReachabilityEngine;
use hier_config_dataplane::traceroute::{FlowDisposition, StartLocation, TracerouteEngine};
use hier_config_ir::{
    AclAction, FabricRedundancyMode, NeutralDeviceConfig, PackedIpv4AclLine, PackedIpv6AclLine,
    QosClassMatchMode, StructureId, StructureKind, TtlMatch, UrpfMode,
    effective_interface_bandwidth_kbps, effective_interface_bandwidth_kbps_with_ext,
};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{
    assert_conc_and_sym, assert_sym_has, dataplane_from_devices, has_no_residual, host_v4,
    ip4 as v4, junos_set, parse_device as lower_platform, render_platform, tcp_flow_ip as tcp_flow,
    trace_default, two_host_l1_dp, udp_flow_ip as udp_flow, v4a, v6_addr,
};

fn host1_dp(
    dev_name: &str,
    dev: NeutralDeviceConfig,
    dev_if: &str,
    host_name: &str,
    host_cidr: &str,
    gw: &str,
) -> Dataplane {
    let snap = NetworkSnapshot::new()
        .with_device(dev_name, dev)
        .with_host(host_v4(host_name, host_cidr, gw.parse().expect("gw")))
        .with_layer1(Layer1Topology::new().with_bidirectional_edge(
            NodeInterface::new(dev_name, dev_if),
            NodeInterface::new(host_name, "eth0"),
        ));
    Dataplane::from_snapshot(&snap)
}

fn chk(
    dp: &Dataplane,
    arena: &mut BddArena,
    start: &StartLocation,
    flow: hier_config_dataplane::Flow,
    disp: FlowDisposition,
) {
    assert_conc_and_sym(dp, arena, &[(start, flow, disp)]);
}

// #8232: Arista EOS `dscp`, `ttl` / `hop-limit`, and `tracked` (Concrete + BDD)

fn assert_eos_ipv4_dscp_ttl_tracked_cases(
    arena: &BddArena,
    acl4: &hier_config_ir::IpAccessList,
    permit_bdd: hier_config_dataplane::bdd::BddId,
) {
    let https_v4 = tcp_flow(v4(10, 0, 1, 10), v4(10, 0, 2, 10), 50000, 443);
    let dns_v4 = udp_flow(v4(10, 0, 1, 10), v4(10, 0, 2, 10), 53000, 53);
    let app_v4 = tcp_flow(v4(10, 0, 1, 10), v4(10, 0, 2, 10), 50001, 8080);

    let pm = PacketMeta::default;
    let d = PacketMeta::with_dscp;
    for (flow, meta, expected) in [
        (https_v4, pm(), AclAction::Deny),
        (https_v4, pm().with_tracked(true), AclAction::Permit),
        (dns_v4, d(46).with_ttl(64), AclAction::Permit),
        (dns_v4, d(0).with_ttl(64), AclAction::Deny),
        (dns_v4, d(46).with_ttl(60), AclAction::Deny),
        (app_v4, pm().with_ttl(45), AclAction::Permit),
        (app_v4, pm().with_ttl(20), AclAction::Deny),
        (app_v4, pm().with_ttl(64), AclAction::Deny),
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

    let eos_cfg = "hostname eos-edge\n\
        interface Ethernet1\n   no switchport\n   ip address 10.0.1.1/24\n   ip access-group EDGE_IN in\n   ipv6 address 2001:db8:1::1/64\n   ipv6 access-group EDGE_V6_IN in\n\
        interface Ethernet2\n   no switchport\n   ip address 10.0.2.1/24\n   ipv6 address 2001:db8:2::1/64\n\
        ip access-list EDGE_IN\n   10 permit tcp any any eq 443 tracked\n   20 permit udp any any eq 53 dscp ef ttl gt 60\n   30 deny tcp any any ttl lt 32\n   40 permit tcp any any eq 8080 ttl range 40 50\n   50 deny ip any any\n\
        ipv6 access-list EDGE_V6_IN\n   10 permit tcp any any eq 443 tracked\n   20 permit udp any any eq 53 dscp cs6 hop-limit eq 64\n   30 deny ipv6 any any\n";

    let dev = lower_platform(Platform::AristaEos, eos_cfg);
    assert!(
        has_no_residual(&dev),
        "EOS ACL dscp/ttl/tracked must produce zero residual"
    );
    let dev_rt = lower_platform(
        Platform::AristaEos,
        &render_platform(&dev, Platform::AristaEos),
    );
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

    let dns_v6 = udp_flow(
        IpAddr::V6(v6_addr("2001:db8:1::10")),
        IpAddr::V6(v6_addr("2001:db8:2::10")),
        53000,
        53,
    );
    let meta_ok = PacketMeta::with_dscp(48).with_ttl(64);
    assert_eq!(
        test_ipv6_filter_with_meta(acl6, dns_v6, meta_ok).action,
        AclAction::Permit
    );
    assert!(HeaderSpace::eval_flow_with_meta(
        &arena,
        compiled6.permit_bdd,
        dns_v6,
        meta_ok
    ));
    assert!(!HeaderSpace::eval_flow_with_meta(
        &arena,
        compiled6.permit_bdd,
        dns_v6,
        PacketMeta::with_dscp(48).with_ttl(63)
    ));

    let dns_v4 = udp_flow(v4(10, 0, 1, 10), v4(10, 0, 2, 10), 53000, 53);
    let dp = host1_dp(
        "eos-edge",
        dev,
        "Ethernet2",
        "h2",
        "10.0.2.10/24",
        "10.0.2.1",
    );
    let tr = TracerouteEngine::new(&dp);
    let start = StartLocation::interface("eos-edge", "Ethernet1");

    let m = |d, t| PacketMeta::with_dscp(d).with_ttl(t);
    assert_eq!(
        tr.trace_with_meta(&start, dns_v4, m(46, 64))[0].disposition,
        FlowDisposition::Accepted
    );
    assert_eq!(
        tr.trace_with_meta(&start, dns_v4, m(0, 64))[0].disposition,
        FlowDisposition::DeniedIn
    );

    let sym = SymbolicReachabilityEngine::new(&dp);
    let flow_bdd = HeaderSpace::encode_flow(&mut arena, dns_v4).unwrap();
    let dscp_ef = HeaderSpace::encode_dscp(&mut arena, 46).unwrap();
    let ttl_64 = HeaderSpace::encode_ttl_match(&mut arena, TtlMatch::eq(64)).unwrap();
    let meta_bdd = arena.and(dscp_ef, ttl_64).unwrap();
    let q_ok = arena.and(flow_bdd, meta_bdd).unwrap();
    let res_ok = sym.reachability(&mut arena, &start, q_ok).unwrap();
    assert!(!res_ok.bdd_for(FlowDisposition::Accepted).is_false());
}

// #7950: Junos Firewall Filter `from dscp` (Zero Residual + Concrete + BDD)

#[test]
fn issue_7950_junos_firewall_filter_from_dscp_concrete_and_bdd() {
    let junos_cfg = format!(
        "set system host-name junos-qos-fw\n{}{}",
        junos_set(
            "interfaces",
            "ge-0/0/0 unit 0 family inet address 10.10.1.1/24; ge-0/0/0 unit 0 family inet filter input VOICE_VIDEO_FILTER; ge-0/0/1 unit 0 family inet address 10.10.2.1/24"
        ),
        junos_set(
            "firewall family inet filter VOICE_VIDEO_FILTER",
            "term ALLOW_VOICE_VIDEO from protocol udp; term ALLOW_VOICE_VIDEO from dscp [ ef af41 10 ]; term ALLOW_VOICE_VIDEO then accept; term DENY_REST then discard"
        ),
    );

    let dev = lower_platform(Platform::JuniperJunos, &junos_cfg);
    assert!(
        has_no_residual(&dev),
        "Junos `from dscp` must be consumed with zero residual"
    );
    let rendered = render_platform(&dev, Platform::JuniperJunos);
    assert!(rendered.contains("from dscp"));
    let dev_rt = lower_platform(Platform::JuniperJunos, &rendered);
    assert_eq!(dev.neutral.ipv4_acls(), dev_rt.neutral.ipv4_acls());

    let dp = host1_dp(
        "junos-qos-fw",
        dev,
        "ge-0/0/1.0",
        "media-srv",
        "10.10.2.50/24",
        "10.10.2.1",
    );
    let tr = TracerouteEngine::new(&dp);
    let start = StartLocation::interface("junos-qos-fw", "ge-0/0/0.0");
    let rtp = udp_flow(v4(10, 10, 1, 10), v4(10, 10, 2, 50), 16384, 16384);

    // EF (46), AF41 (34), and numeric 10 (af11) are permitted; BE (0) is denied.
    for (dscp, disp) in [
        (46u8, FlowDisposition::Accepted),
        (34, FlowDisposition::Accepted),
        (10, FlowDisposition::Accepted),
        (0, FlowDisposition::DeniedIn),
    ] {
        assert_eq!(
            tr.trace_with_dscp(&start, rtp, dscp)[0].disposition,
            disp,
            "DSCP {dscp} disposition mismatch"
        );
    }

    let mut arena = BddArena::new();
    let sym = SymbolicReachabilityEngine::new(&dp);
    let rtp_bdd = HeaderSpace::encode_flow(&mut arena, rtp).unwrap();
    for (dscp, disp) in [
        (34u8, FlowDisposition::Accepted),
        (0, FlowDisposition::DeniedIn),
    ] {
        let d = HeaderSpace::encode_dscp(&mut arena, dscp).unwrap();
        let q = arena.and(rtp_bdd, d).unwrap();
        assert!(
            !sym.reachability(&mut arena, &start, q)
                .unwrap()
                .bdd_for(disp)
                .is_false()
        );
    }
}

// #7137: Cisco IOS `ip nat inside source route-map ... pool ... reversible`

#[test]
fn issue_7137_ios_nat_route_map_pool_reversible_concrete_and_symbolic() {
    let make_router = |reversible: bool| -> NeutralDeviceConfig {
        let rev_kw = if reversible { " reversible" } else { "" };
        let cfg = format!(
            "hostname nat-rtr\ninterface GigabitEthernet0/0\n ip address 10.1.1.1 255.255.255.0\n ip nat inside\n\
             interface GigabitEthernet0/1\n ip address 198.51.100.1 255.255.255.0\n ip nat outside\n\
             ip nat pool NAT_POOL 198.51.100.50 198.51.100.50 netmask 255.255.255.0\n\
             ip access-list extended ACL_PARTNER\n permit tcp host 10.1.1.10 host 203.0.113.20\n\
             route-map RM_PARTNER permit 10\n match ip address ACL_PARTNER\n match interface GigabitEthernet0/1\n\
             ip nat inside source route-map RM_PARTNER pool NAT_POOL{rev_kw}\n\
             ip route 203.0.113.0 255.255.255.0 198.51.100.254\n"
        );
        let dev = lower_platform(Platform::CiscoIos, &cfg);
        assert_eq!(dev.neutral.nat_rules().len(), 1);
        assert_eq!(
            dev.neutral.nat_rules()[0].match_route_map.as_deref(),
            Some("RM_PARTNER")
        );
        assert_eq!(dev.neutral.nat_rules()[0].reversible, reversible);
        assert_eq!(
            render_platform(&dev, Platform::CiscoIos).contains("reversible"),
            reversible
        );
        dev
    };

    let build_dp = |reversible: bool| -> Dataplane {
        let gw = lower_platform(
            Platform::CiscoIos,
            "\
hostname wan-gw
interface GigabitEthernet0/0
 ip address 198.51.100.254 255.255.255.0
interface GigabitEthernet0/1
 ip address 203.0.113.1 255.255.255.0
ip route 198.51.100.50 255.255.255.255 198.51.100.1
",
        );
        let l1 = [
            ("nat-rtr", "GigabitEthernet0/0", "inside-srv", "eth0"),
            (
                "nat-rtr",
                "GigabitEthernet0/1",
                "wan-gw",
                "GigabitEthernet0/0",
            ),
            ("wan-gw", "GigabitEthernet0/1", "partner-host", "eth0"),
            ("wan-gw", "GigabitEthernet0/1", "stranger-host", "eth0"),
        ]
        .into_iter()
        .fold(Layer1Topology::new(), |t, (a, ai, b, bi)| {
            t.with_bidirectional_edge(NodeInterface::new(a, ai), NodeInterface::new(b, bi))
        });
        let snap = NetworkSnapshot::new()
            .with_device("nat-rtr", make_router(reversible))
            .with_device("wan-gw", gw)
            .with_host(host_v4("inside-srv", "10.1.1.10/24", v4a(10, 1, 1, 1)))
            .with_host(host_v4(
                "partner-host",
                "203.0.113.20/24",
                v4a(203, 0, 113, 1),
            ))
            .with_host(host_v4(
                "stranger-host",
                "203.0.113.99/24",
                v4a(203, 0, 113, 1),
            ))
            .with_layer1(l1);
        Dataplane::from_snapshot(&snap)
    };

    // 1. With `reversible`:
    let dp_rev = build_dp(true);
    let outbound = tcp_flow(v4(10, 1, 1, 10), v4(203, 0, 113, 20), 49152, 443);
    assert_eq!(
        trace_default(&dp_rev, "inside-srv", outbound)[0].disposition,
        FlowDisposition::Accepted
    );

    let inbound_ok = tcp_flow(v4(203, 0, 113, 20), v4(198, 51, 100, 50), 52000, 443);
    let in_traces = trace_default(&dp_rev, "partner-host", inbound_ok);
    assert_eq!(in_traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(
        in_traces[0].hops.last().unwrap().node,
        "inside-srv",
        "reversible pool NAT must deliver outside-initiated partner flow to inside-srv"
    );

    let inbound_bad = tcp_flow(v4(203, 0, 113, 99), v4(198, 51, 100, 50), 52000, 443);
    assert_ne!(
        trace_default(&dp_rev, "stranger-host", inbound_bad)[0]
            .hops
            .last()
            .unwrap()
            .node,
        "inside-srv",
        "unauthorized peer must NOT reverse-DNAT into inside-srv"
    );

    let mut arena = BddArena::new();
    assert_sym_has(
        &SymbolicReachabilityEngine::new(&dp_rev),
        &mut arena,
        &StartLocation::node_vrf("partner-host", "default"),
        inbound_ok,
        FlowDisposition::Accepted,
    );

    // 2. Without `reversible`: inbound partner-host -> 198.51.100.50 is NOT reverse-translated.
    let dp_norev = build_dp(false);
    assert_ne!(
        trace_default(&dp_norev, "partner-host", inbound_ok)[0]
            .hops
            .last()
            .unwrap()
            .node,
        "inside-srv"
    );
}

// #8078: Multi-Vendor uRPF CLI Lowering & Auto-Enforcement

#[test]
fn issue_8078_urpf_cli_lowering_and_auto_enforcement_across_vendors() {
    let ios = lower_platform(
        Platform::CiscoIos,
        "hostname r-ios\ninterface GigabitEthernet0/0\n ip address 10.0.1.1 255.255.255.0\n ip verify unicast source reachable-via rx\n\
         interface GigabitEthernet0/1\n ip address 10.0.2.1 255.255.255.0\n ip verify unicast source reachable-via any allow-default\n\
         interface GigabitEthernet0/2\n ip address 198.51.100.1 255.255.255.0\nip route 0.0.0.0 0.0.0.0 198.51.100.254\n",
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

    for (platform, cfg, iface, expected) in [
        (
            Platform::CiscoNxos,
            "interface Ethernet1/1\n  ip verify unicast source reachable-via rx\n",
            "Ethernet1/1",
            UrpfMode::Strict,
        ),
        (
            Platform::AristaEos,
            "interface Ethernet1\n   ip verify unicast source reachable-via any\n",
            "Ethernet1",
            UrpfMode::Loose,
        ),
        (
            Platform::CiscoXr,
            "interface TenGigE0/0/0/0\n ipv4 verify unicast source reachable-via rx\n!\n",
            "TenGigE0/0/0/0",
            UrpfMode::Strict,
        ),
        (
            Platform::JuniperJunos,
            "set interfaces ge-0/0/0 unit 0 family inet rpf-check\n",
            "ge-0/0/0.0",
            UrpfMode::Strict,
        ),
        (
            Platform::JuniperJunos,
            "set interfaces ge-0/0/1 unit 0 family inet rpf-check mode loose\n",
            "ge-0/0/1.0",
            UrpfMode::Loose,
        ),
    ] {
        let dev = lower_platform(platform, cfg);
        assert_eq!(dev.neutral.interfaces[iface].urpf_mode(), Some(expected));
    }

    // Auto-enforcement in TracerouteEngine & SymbolicReachabilityEngine WITHOUT `.with_urpf()`!
    let dp = host1_dp(
        "r-ios",
        ios,
        "GigabitEthernet0/2",
        "isp",
        "198.51.100.254/24",
        "198.51.100.1",
    );
    let tr = TracerouteEngine::new(&dp);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let mut arena = BddArena::new();

    // Gi0/0 (Strict, no allow-default): connected 10.0.1.5 passes; spoofed 8.8.8.8 fails!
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
    assert_sym_has(
        &sym,
        &mut arena,
        &start_g0,
        spoof_g0,
        FlowDisposition::DeniedIn,
    );

    // Gi0/1 (Loose WITH allow-default): 8.8.8.8 matches 0.0.0.0/0 -> Gi0/2 and PASSES!
    let start_g1 = StartLocation::interface("r-ios", "GigabitEthernet0/1");
    assert_eq!(
        tr.trace(&start_g1, spoof_g0)[0].disposition,
        FlowDisposition::Accepted
    );
}

// #6186: Junos `filter group` & `from interface` / `from interface-group`

#[test]
fn issue_6186_junos_filter_group_and_from_interface_auto_enforced() {
    let junos_cfg = format!(
        "set system host-name junos-re\n{}{}",
        junos_set(
            "interfaces",
            "ge-0/0/0 unit 0 family inet address 10.0.0.1/30; ge-0/0/0 unit 0 family inet filter group UNTRUST_GRP; ge-0/0/1 unit 0 family inet address 10.0.1.1/30; ge-0/0/1 unit 0 family inet filter group TRUST_GRP; lo0 unit 0 family inet address 192.0.2.1/32; lo0 unit 0 family inet filter input PROTECT_RE"
        ),
        junos_set(
            "firewall family inet filter PROTECT_RE",
            "term BLOCK_UNTRUST_SSH from protocol tcp; term BLOCK_UNTRUST_SSH from destination-port 22; term BLOCK_UNTRUST_SSH from interface-group UNTRUST_GRP; term BLOCK_UNTRUST_SSH then discard; term ALLOW_TRUST_SSH from protocol tcp; term ALLOW_TRUST_SSH from destination-port 22; term ALLOW_TRUST_SSH from interface ge-0/0/1.0; term ALLOW_TRUST_SSH then accept; term DENY_ALL then discard"
        ),
    );

    let dev = lower_platform(Platform::JuniperJunos, &junos_cfg);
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

    let dp = dataplane_from_devices([("junos-re", dev)]);
    // Notice: NO `.with_interface_filter_context(...)` needed!
    let mut a = BddArena::new();
    let s0 = StartLocation::interface("junos-re", "ge-0/0/0.0");
    let s1 = StartLocation::interface("junos-re", "ge-0/0/1.0");
    let f0 = tcp_flow(v4(10, 0, 0, 2), v4(192, 0, 2, 1), 50000, 22);
    let f1 = tcp_flow(v4(10, 0, 1, 2), v4(192, 0, 2, 1), 50000, 22);
    chk(&dp, &mut a, &s0, f0, FlowDisposition::DeniedIn);
    chk(&dp, &mut a, &s1, f1, FlowDisposition::Accepted);
}

// #1260 & #1296: Cisco IOS ZBFW Deny-ACE Accuracy & CBAC Stateful Return

#[test]
fn issue_1260_ios_zbfw_class_map_deny_ace_honored_in_concrete_and_bdd() {
    let ios_cfg = "hostname zbfw-rtr\nzone security INSIDE\nzone security OUTSIDE\n\
        ip access-list extended CORP_FILTER\n 10 deny tcp host 10.1.1.99 any eq 443\n 20 permit tcp 10.1.1.0 0.0.0.255 any eq 443\n\
        class-map type inspect match-all CM_HTTPS\n match access-group name CORP_FILTER\n\
        policy-map type inspect PM_IN_OUT\n class type inspect CM_HTTPS\n  inspect\n\
        zone-pair security ZP_IN_OUT source INSIDE destination OUTSIDE\n service-policy type inspect PM_IN_OUT\n\
        interface GigabitEthernet0/0\n ip address 10.1.1.1 255.255.255.0\n zone-member security INSIDE\n\
        interface GigabitEthernet0/1\n ip address 203.0.113.1 255.255.255.0\n zone-member security OUTSIDE\n";

    let dev = lower_platform(Platform::CiscoIos, ios_cfg);
    let dp = host1_dp(
        "zbfw-rtr",
        dev,
        "GigabitEthernet0/1",
        "web",
        "203.0.113.50/24",
        "203.0.113.1",
    );
    let s = StartLocation::interface("zbfw-rtr", "GigabitEthernet0/0");
    let mut a = BddArena::new();
    let f1 = tcp_flow(v4(10, 1, 1, 99), v4(203, 0, 113, 50), 50000, 443);
    let f2 = tcp_flow(v4(10, 1, 1, 10), v4(203, 0, 113, 50), 50000, 443);
    chk(&dp, &mut a, &s, f1, FlowDisposition::DeniedOut);
    chk(&dp, &mut a, &s, f2, FlowDisposition::Accepted);
}

#[test]
fn issue_1296_ios_cbac_stateful_return_traffic_bypasses_wan_acl() {
    let ios_cfg = "hostname cbac-rtr\nip inspect name CBAC_WAN tcp\nip access-list extended WAN_IN_BLOCK\n deny ip any any\n\
        interface GigabitEthernet0/0\n ip address 10.1.1.1 255.255.255.0\n\
        interface GigabitEthernet0/1\n ip address 203.0.113.1 255.255.255.0\n ip access-group WAN_IN_BLOCK in\n ip inspect CBAC_WAN out\n";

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

    let h1 = (
        "GigabitEthernet0/0",
        "lan-pc",
        "10.1.1.10/24",
        v4a(10, 1, 1, 1),
    );
    let h2 = (
        "GigabitEthernet0/1",
        "wan-srv",
        "203.0.113.50/24",
        v4a(203, 0, 113, 1),
    );
    let dp = two_host_l1_dp("cbac-rtr", dev, h1, h2);
    let tr = TracerouteEngine::new(&dp);
    let lan = StartLocation::node_vrf("lan-pc", "default");
    // Inspected TCP return bypasses WAN_IN_BLOCK; uninspected UDP return is blocked.
    for (flow, rev_disp, msg) in [
        (
            tcp_flow(v4(10, 1, 1, 10), v4(203, 0, 113, 50), 51000, 443),
            FlowDisposition::Accepted,
            "CBAC-inspected TCP return traffic must bypass WAN_IN_BLOCK",
        ),
        (
            udp_flow(v4(10, 1, 1, 10), v4(203, 0, 113, 50), 51000, 53),
            FlowDisposition::DeniedIn,
            "Uninspected UDP return traffic must still be blocked by WAN_IN_BLOCK",
        ),
    ] {
        let bidir = tr.trace_bidirectional(&lan, flow);
        assert_eq!(
            bidir[0].forward_trace.disposition,
            FlowDisposition::Accepted
        );
        assert_eq!(bidir[0].reverse_traces[0].disposition, rev_disp, "{msg}");
    }

    // Unsolicited WAN -> LAN TCP SYN is blocked by WAN_IN_BLOCK!
    let wan_syn = tcp_flow(v4(203, 0, 113, 50), v4(10, 1, 1, 10), 60000, 22);
    assert_eq!(
        tr.trace(&StartLocation::node_vrf("wan-srv", "default"), wan_syn)[0].disposition,
        FlowDisposition::DeniedIn
    );
}

// #1835: Cisco IOS-XR `class-map` Negated Match (`match not dscp`)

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

    // TCP with DSCP BE (0) matches; TCP with DSCP EF (46)/CS6 (48) or UDP fails.
    assert!(cm.matches(0, None, None, 6, None, |_, _| false));
    assert!(!cm.matches(46, None, None, 6, None, |_, _| false));
    assert!(!cm.matches(48, None, None, 6, None, |_, _| false));
    assert!(!cm.matches(0, None, None, 17, None, |_, _| false));

    let emitted = render_platform(&dev, Platform::CiscoXr);
    assert!(emitted.contains("match not dscp ef cs6"));
    let rt = lower_platform(Platform::CiscoXr, &emitted);
    assert_eq!(dev.neutral.qos_class_maps(), rt.neutral.qos_class_maps());
}

// #10400, #5686 & LV#43: Reth Bandwidth, SNMP Trap Link-Status, Cumulus Speed

#[test]
fn issue_10400_5686_and_lv43_bandwidth_and_snmp_trap_modeling() {
    let junos_redundant = "\
set chassis fabric redundancy-mode redundant
set interfaces ge-0/0/0 gigether-options redundant-parent reth0
set interfaces ge-0/0/0 no-traps
set interfaces ge-7/0/0 gigether-options redundant-parent reth0
set interfaces reth0 unit 0 family inet address 10.0.0.1/24
";
    for (cfg, mode, bw) in [
        (
            junos_redundant.to_string(),
            FabricRedundancyMode::Redundant,
            1_000_000,
        ),
        (
            junos_redundant.replace("redundant\n", "increased-bandwidth\n"),
            FabricRedundancyMode::IncreasedBandwidth,
            2_000_000,
        ),
    ] {
        let dev = lower_platform(Platform::JuniperJunos, &cfg);
        assert_eq!(
            dev.vendor_ext
                .as_deref()
                .and_then(|e| e.data().fabric_redundancy_mode),
            Some(mode)
        );
        assert_eq!(
            dev.neutral.interfaces["ge-0/0/0"].snmp_trap_link_status(),
            Some(false)
        );
        assert_eq!(
            effective_interface_bandwidth_kbps_with_ext(
                &dev.neutral,
                dev.vendor_ext.as_deref(),
                "reth0"
            ),
            Some(bw)
        );
    }

    // #5686 on Cisco IOS
    let ios_snmp = lower_platform(
        Platform::CiscoIos,
        "interface GigabitEthernet0/1\n no snmp trap link-status\n",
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

// #6185 & #6128: Static ARP Entries & `ip local-proxy-arp` (Concrete + BDD)

#[test]
fn issue_6185_static_arp_l2_interface_and_nexthop_concrete_and_symbolic() {
    let junos_cfg = "\
set system host-name srx-arp
set interfaces irb unit 10 family inet address 10.10.10.1/24 arp 10.10.10.50 l2-interface xe-0/0/1.0 mac 00:11:22:33:44:55
set interfaces xe-0/0/1 unit 0 family ethernet-switching
set interfaces ge-0/0/2 unit 0 family inet address 172.16.0.1/24 arp 172.16.0.254 mac 00:50:56:aa:bb:cc
set routing-options static route 198.51.100.0/24 next-hop 172.16.0.254
";
    let dev = lower_platform(Platform::JuniperJunos, junos_cfg);
    let dp = host1_dp(
        "srx-arp",
        dev,
        "xe-0/0/1",
        "srv-l2",
        "10.10.10.50/24",
        "10.10.10.1",
    );
    let s = StartLocation::node_vrf("srx-arp", "default");
    let mut a = BddArena::new();
    let f1 = tcp_flow(v4(10, 10, 10, 1), v4(10, 10, 10, 50), 40000, 80);
    let f2 = tcp_flow(v4(172, 16, 0, 1), v4(198, 51, 100, 25), 40000, 80);
    chk(&dp, &mut a, &s, f1, FlowDisposition::Accepted);
    chk(&dp, &mut a, &s, f2, FlowDisposition::DeliveredToSubnet);
}

#[test]
fn issue_6128_local_proxy_arp_isolated_hosts_concrete_and_symbolic() {
    let build_dp = |enable_local_proxy_arp: bool| -> Dataplane {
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
        let h1 = (
            "GigabitEthernet0/1",
            "iso-h1",
            "10.0.1.10/24",
            v4a(10, 0, 1, 1),
        );
        let h2 = (
            "GigabitEthernet0/2",
            "iso-h2",
            "10.0.1.200/25",
            v4a(10, 0, 1, 129),
        );
        two_host_l1_dp(
            "agg-rtr",
            lower_platform(Platform::CiscoIos, &rtr_cfg),
            h1,
            h2,
        )
    };

    let flow = tcp_flow(v4(10, 0, 1, 10), v4(10, 0, 1, 200), 50000, 443);
    let start = StartLocation::node_vrf("iso-h1", "default");
    let mut arena = BddArena::new();

    for (enabled, expected) in [
        (false, FlowDisposition::NeighborUnreachable),
        (true, FlowDisposition::Accepted),
    ] {
        let dp = build_dp(enabled);
        assert_conc_and_sym(&dp, &mut arena, &[(&start, flow, expected)]);
    }
}

// LV#34: Junos SRX `SELF` / `junos-host` Zone Default-Deny on `FibAction::Accept`

#[test]
fn lv_34_junos_srx_self_zone_default_deny_on_local_accept() {
    let srx_cfg = format!(
        "set system host-name srx-edge\n{}{}{}",
        junos_set(
            "interfaces",
            "ge-0/0/0 unit 0 family inet address 203.0.113.1/24; ge-0/0/1 unit 0 family inet address 10.0.0.1/24; lo0 unit 0 family inet address 10.255.255.1/32"
        ),
        junos_set(
            "security zones security-zone",
            "UNTRUST interfaces ge-0/0/0.0; TRUST interfaces ge-0/0/1.0; SELF interfaces lo0.0"
        ),
        junos_set(
            "security policies from-zone TRUST to-zone SELF policy ALLOW_TRUST_SSH",
            "match source-address any; match destination-address any; match application junos-ssh; then permit"
        ),
    );

    let dp =
        dataplane_from_devices([("srx-edge", lower_platform(Platform::JuniperJunos, &srx_cfg))]);
    let mut a = BddArena::new();
    let untrust = StartLocation::interface("srx-edge", "ge-0/0/0.0");
    let trust = StartLocation::interface("srx-edge", "ge-0/0/1.0");
    let f_u = tcp_flow(v4(203, 0, 113, 50), v4(10, 255, 255, 1), 55000, 22);
    let f_t22 = tcp_flow(v4(10, 0, 0, 50), v4(10, 255, 255, 1), 55000, 22);
    let f_t23 = tcp_flow(v4(10, 0, 0, 50), v4(10, 255, 255, 1), 55000, 23);
    chk(&dp, &mut a, &untrust, f_u, FlowDisposition::DeniedIn);
    chk(&dp, &mut a, &trust, f_t22, FlowDisposition::Accepted);
    chk(&dp, &mut a, &trust, f_t23, FlowDisposition::DeniedIn);
}
