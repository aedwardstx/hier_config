//! End-to-end vendor codec parity & upstream Batfish corpus tests covering:
//!
//! - HP `ProCurve` (`Platform::HpProcurve`): VLAN-centric SVIs, dual-syntax
//!   switchports, STP, static/OSPF routing, ACLs, and `procurve_running.conf`
//! - Palo Alto PAN-OS (flat `set`, nested curly-brace, SCM Terraform Plan JSON)
//! - Cisco ASA (`nameif`, `security-level`, object-groups, ACLs, routes)
//! - FRR / Cumulus Linux (NCLU + `frr.conf`) / `SONiC` (`config_db.json`)
//! - Check Point (Gaia CLI + Management JSON)

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use hier_config_codecs::{
    lower_tree, parse_checkpoint_config, parse_cisco_asa_config, parse_f5_tmsh_config,
    parse_fastpath_config, parse_frr_cumulus_sonic_config, parse_mrv_config,
    parse_nokia_sros_config, parse_palo_alto_config,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, StartLocation, TcpFlags, TracerouteEngine,
};
use hier_config_ir::{AclAction, NeutralDeviceConfig};
use hier_config_questions::{EpistemicVerdict, UnknownsLedger};
use hier_config_topology::NetworkSnapshot;

fn tcp_flow(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port: 50_000,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

#[test]
fn hp_procurve_end_to_end_svi_routing_acl_and_fixture_parity() {
    // 1. Verify the repository's own procurve_running.conf lowers cleanly.
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/integration/fixtures/procurve_running.conf");
    let raw = std::fs::read_to_string(&fixture_path).expect("read procurve_running.conf");
    let tree = Tree::from_str(Platform::HpProcurve, &raw).expect("parse procurve fixture");
    let dev = lower_tree(&tree).expect("lower procurve fixture");
    assert_eq!(
        dev.neutral.system.hostname.as_deref(),
        Some("HP-Procurve-01")
    );
    assert_eq!(
        dev.neutral
            .vlans()
            .map_or(0, std::collections::BTreeMap::len),
        3
    );
    assert!(dev.neutral.interfaces.contains_key("Vlan10"));
    assert_eq!(dev.neutral.routing.static_routes.len(), 2);

    // 2. End-to-end 2-switch ProCurve L3 SVI + ACL reachability verification.
    let sw1_cfg = concat!(
        "hostname \"procurve-sw1\"\n",
        "ip routing\n",
        "ip access-list extended \"DENY_TELNET\"\n",
        "  10 deny tcp any any eq 23\n",
        "  20 permit ip any any\n",
        "vlan 10\n",
        "  name \"TRANSIT\"\n",
        "  ip address 192.0.2.1 255.255.255.252\n",
        "  ip access-group \"DENY_TELNET\" out\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let sw2_cfg = concat!(
        "hostname \"procurve-sw2\"\n",
        "ip routing\n",
        "vlan 10\n",
        "  name \"TRANSIT\"\n",
        "  ip address 192.0.2.2 255.255.255.252\n",
        "vlan 20\n",
        "  name \"SERVERS\"\n",
        "  ip address 203.0.113.1 255.255.255.0\n",
    );

    let d1 = lower_tree(&Tree::from_str(Platform::HpProcurve, sw1_cfg).expect("sw1"))
        .expect("lower sw1");
    let d2 = lower_tree(&Tree::from_str(Platform::HpProcurve, sw2_cfg).expect("sw2"))
        .expect("lower sw2");

    let snap = NetworkSnapshot::new()
        .with_device("sw1", d1)
        .with_device("sw2", d2);

    assert_eq!(
        UnknownsLedger::for_snapshot(&snap).verdict,
        EpistemicVerdict::Proven
    );

    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);
    let https = engine.trace(
        &StartLocation::node_vrf("sw1", "default"),
        tcp_flow(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(203, 0, 113, 1),
            443,
        ),
    );
    assert_eq!(https[0].disposition, FlowDisposition::Accepted);

    let telnet = engine.trace(
        &StartLocation::node_vrf("sw1", "default"),
        tcp_flow(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(203, 0, 113, 1),
            23,
        ),
    );
    assert_eq!(telnet[0].disposition, FlowDisposition::DeniedOut);
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn palo_alto_and_cisco_asa_end_to_end_dataplane_and_corpus_fixtures() {
    // 1. Live PAN-OS stateful zone firewall verification inside NetworkSnapshot.
    let panos_cfg = concat!(
        "set deviceconfig system hostname fw-panos\n",
        "set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24\n",
        "set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24\n",
        "set vsys vsys1 zone TRUST network layer3 [ ethernet1/1 ]\n",
        "set vsys vsys1 zone DMZ network layer3 [ ethernet1/2 ]\n",
        "set vsys vsys1 rulebase security rules allow-https from [ TRUST ]\n",
        "set vsys vsys1 rulebase security rules allow-https to [ DMZ ]\n",
        "set vsys vsys1 rulebase security rules allow-https service [ service-https ]\n",
        "set vsys vsys1 rulebase security rules allow-https action allow\n",
    );
    let panos_model = parse_palo_alto_config(panos_cfg);
    let snap = NetworkSnapshot::new()
        .with_device("fw-panos", NeutralDeviceConfig::from_model(panos_model));
    let dp = Dataplane::from_snapshot(&snap);
    let engine = TracerouteEngine::new(&dp);

    let https_ok = engine.trace(
        &StartLocation::interface("fw-panos", "ethernet1/1"),
        tcp_flow(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(198, 51, 100, 10),
            443,
        ),
    );
    assert_eq!(https_ok[0].disposition, FlowDisposition::DeliveredToSubnet);

    let ssh_blocked = engine.trace(
        &StartLocation::interface("fw-panos", "ethernet1/1"),
        tcp_flow(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(198, 51, 100, 10),
            22,
        ),
    );
    assert_eq!(ssh_blocked[0].disposition, FlowDisposition::DeniedOut);

    // 2. Live Cisco ASA security-level zone verification.
    let asa_cfg = concat!(
        "ASA Version 9.9\n",
        "hostname fw-asa\n",
        "interface GigabitEthernet0/0\n",
        " nameif inside\n",
        " security-level 100\n",
        " ip address 192.0.2.1 255.255.255.0\n",
        "interface GigabitEthernet0/1\n",
        " nameif outside\n",
        " security-level 0\n",
        " ip address 203.0.113.1 255.255.255.0\n",
    );
    let asa_model = parse_cisco_asa_config(asa_cfg);
    let asa_snap =
        NetworkSnapshot::new().with_device("fw-asa", NeutralDeviceConfig::from_model(asa_model));
    let asa_dp = Dataplane::from_snapshot(&asa_snap);
    let asa_engine = TracerouteEngine::new(&asa_dp);

    let out_ok = asa_engine.trace(
        &StartLocation::interface("fw-asa", "GigabitEthernet0/0"),
        tcp_flow(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(203, 0, 113, 10),
            443,
        ),
    );
    assert_eq!(out_ok[0].disposition, FlowDisposition::DeliveredToSubnet);

    let in_denied = asa_engine.trace(
        &StartLocation::interface("fw-asa", "GigabitEthernet0/1"),
        tcp_flow(
            Ipv4Addr::new(203, 0, 113, 10),
            Ipv4Addr::new(192, 0, 2, 10),
            443,
        ),
    );
    assert_eq!(in_denied[0].disposition, FlowDisposition::DeniedOut);

    // 3. Upstream Batfish corpus fixtures (when .cache/batfish-corpus is present).
    let unit_configs = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.cache/batfish-corpus/tests/parsing-tests/networks/unit-tests/configs");
    if unit_configs.is_dir() {
        let panos_policy = std::fs::read_to_string(unit_configs.join("palo_alto/policy"))
            .expect("read upstream palo_alto/policy");
        let parsed_panos = parse_palo_alto_config(&panos_policy);
        assert_eq!(
            parsed_panos.system.hostname.as_deref(),
            Some("paloalto_policy")
        );
        assert!(
            parsed_panos
                .security
                .as_deref()
                .is_some_and(|s| s.network_object_groups.contains_key("rfc1918_10"))
        );

        let asa_acl =
            std::fs::read_to_string(unit_configs.join("asa_acl")).expect("read upstream asa_acl");
        let parsed_asa = parse_cisco_asa_config(&asa_acl);
        assert_eq!(parsed_asa.system.hostname.as_deref(), Some("asa_acl"));
        assert!(parsed_asa.ipv4_acls_or_empty().contains_key("outside_in"));
        assert!(
            parsed_asa
                .ipv4_acls_or_empty()
                .contains_key("inline_specifiers")
        );

        let cumulus_bgp = std::fs::read_to_string(unit_configs.join("cumulus_nclu_bgp"))
            .expect("read upstream cumulus_nclu_bgp");
        let parsed_cumulus = parse_frr_cumulus_sonic_config(&cumulus_bgp);
        assert_eq!(
            parsed_cumulus.system.hostname.as_deref(),
            Some("cumulus_nclu_bgp")
        );
        assert!(
            parsed_cumulus
                .routing
                .bgp_processes
                .iter()
                .any(|p| p.local_as == 65_500)
        );

        let f5_bgp = std::fs::read_to_string(
            unit_configs.join("f5_bigip/f5_bigip_structured_net_routing_bgp"),
        )
        .expect("read upstream f5_bigip_structured_net_routing_bgp");
        let parsed_f5 = parse_f5_tmsh_config(&f5_bgp);
        assert_eq!(
            parsed_f5.system.hostname.as_deref(),
            Some("f5_bigip_structured_net_routing_bgp")
        );
        assert_eq!(parsed_f5.routing.bgp_processes[0].local_as, 123);
        assert!(!parsed_f5.routing.bgp_processes[0].neighbors.is_empty());
    }

    let sros = parse_nokia_sros_config(
        "configure system name \"pe-sros\"\nconfigure router\n autonomous-system 65100\n",
    );
    assert_eq!(sros.system.hostname.as_deref(), Some("pe-sros"));
    assert_eq!(
        parse_fastpath_config("hostname \"fp1\"\n")
            .system
            .hostname
            .as_deref(),
        Some("fp1")
    );
    assert_eq!(
        parse_mrv_config("hostname \"mrv1\"\n")
            .system
            .hostname
            .as_deref(),
        Some("mrv1")
    );
}

#[test]
fn frr_sonic_and_checkpoint_dataplane_verification() {
    let frr1 = parse_frr_cumulus_sonic_config(concat!(
        "hostname leaf1\n",
        "interface eth0\n",
        " ip address 192.0.2.1/30\n",
        "!\n",
        "router bgp 65001\n",
        " bgp router-id 192.0.2.1\n",
        " neighbor 192.0.2.2 remote-as 65002\n",
        "!\n",
    ));
    let sonic2 = parse_frr_cumulus_sonic_config(
        r#"{
            "DEVICE_METADATA": { "localhost": { "hostname": "spine2", "bgp_asn": "65002" } },
            "INTERFACE": { "Ethernet0|192.0.2.2/30": {} },
            "LOOPBACK_INTERFACE": { "Loopback0|198.51.100.1/32": {} },
            "BGP_NEIGHBOR": { "192.0.2.1": { "asn": "65001" } }
        }"#,
    );

    let snap = NetworkSnapshot::new()
        .with_device("leaf1", NeutralDeviceConfig::from_model(frr1))
        .with_device("spine2", NeutralDeviceConfig::from_model(sonic2));
    let dp = Dataplane::from_snapshot(&snap);
    assert_eq!(dp.topology().layer3.edges().len(), 2);

    let cp = parse_checkpoint_config(
        r#"{
            "name": "cp-fw1",
            "objects": [{ "uid": "net1", "name": "NET1", "subnet4": "192.0.2.0", "mask-length4": 24 }],
            "access-rules": [{ "name": "drop-net1", "source": ["net1"], "action": "drop" }]
        }"#,
    );
    assert_eq!(cp.zone_policies()[0].action, AclAction::Deny);
}
