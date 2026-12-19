//! Integration tests for [`EigrpEdgesQuestion`], [`EdgeType::Eigrp`], and
//! [`RoutesQuestion`] protocol reporting for EIGRP and RIP.
//!
//! All IPv4 addresses strictly use RFC 5737 documentation ranges.

use hier_config_dataplane::{Dataplane, RouteProtocol};
use hier_config_ir::{
    DEFAULT_VRF, EigrpNetwork, EigrpProcess, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, RipProcess, SwitchportMode,
};
use hier_config_questions::{
    AnswerValue, EdgeType, EdgesQuestion, EigrpEdgesQuestion, RoutesQuestion,
};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

fn routed_iface(name: &str, cidr: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface
        .l3_mut()
        .ipv4_addresses
        .push(cidr.parse::<Ipv4Prefix>().expect("valid ipv4 prefix"));
    iface
}

fn device_config(hostname: &str, mut model: NeutralConfig) -> NeutralDeviceConfig {
    model.system.hostname = Some(hostname.to_string());
    NeutralDeviceConfig::from_model(model)
}

#[test]
fn eigrp_edges_question_and_edges_question_edge_type_eigrp() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.1/30"),
    );
    let mut e1 = EigrpProcess::new(100);
    e1.networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    r1.routing.eigrp_processes.push(e1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.2/30"),
    );
    r2.interfaces.insert(
        "Loopback0".into(),
        routed_iface("Loopback0", "203.0.113.2/32"),
    );
    let mut e2 = EigrpProcess::new(100);
    e2.networks
        .push(EigrpNetwork::new("192.0.2.0/24".parse().expect("prefix")));
    e2.networks
        .push(EigrpNetwork::new("203.0.113.2/32".parse().expect("prefix")));
    r2.routing.eigrp_processes.push(e2);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "GigabitEthernet0/1"),
        NodeInterface::new("r2", "GigabitEthernet0/1"),
    ));

    let snap = NetworkSnapshot::new()
        .with_device("r1", device_config("r1", r1))
        .with_device("r2", device_config("r2", r2))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);

    let tbl = EigrpEdgesQuestion::new().execute(&dp);
    let col_names: Vec<&str> = tbl.columns().iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        col_names,
        vec![
            "Interface",
            "IP",
            "Remote_Interface",
            "Remote_IP",
            "ASN",
            "VRF",
        ]
    );
    assert_eq!(tbl.rows().len(), 2);
    assert_eq!(
        tbl.rows()[0].get("Interface"),
        Some(&AnswerValue::String("r1[GigabitEthernet0/1]".into()))
    );
    assert_eq!(
        tbl.rows()[0].get("IP"),
        Some(&AnswerValue::String("192.0.2.1".into()))
    );
    assert_eq!(
        tbl.rows()[0].get("Remote_Interface"),
        Some(&AnswerValue::String("r2[GigabitEthernet0/1]".into()))
    );
    assert_eq!(
        tbl.rows()[0].get("Remote_IP"),
        Some(&AnswerValue::String("192.0.2.2".into()))
    );
    assert_eq!(tbl.rows()[0].get("ASN"), Some(&AnswerValue::from(100_i64)));
    assert_eq!(
        tbl.rows()[0].get("VRF"),
        Some(&AnswerValue::String(DEFAULT_VRF.into()))
    );

    let from_dp = EdgesQuestion::new(EdgeType::Eigrp).execute_dataplane(&dp);
    let from_snap = EdgesQuestion::new(EdgeType::Eigrp).execute(&snap);
    assert_eq!(from_dp, tbl);
    assert_eq!(from_snap, tbl);

    let filtered = EigrpEdgesQuestion::new()
        .with_nodes(vec!["r99".into()])
        .execute(&dp);
    assert_eq!(filtered.rows(), []);

    let routes_tbl = RoutesQuestion::new()
        .with_nodes(vec!["r1".into()])
        .with_protocols(vec![RouteProtocol::EigrpInternal])
        .execute(&dp);
    assert_eq!(routes_tbl.rows().len(), 1);
    assert_eq!(
        routes_tbl.rows()[0].get("protocol"),
        Some(&AnswerValue::String("eigrp_internal".into()))
    );
}

#[test]
fn routes_question_reports_rip_protocol() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.1/30"),
    );
    let mut rip1 = RipProcess::new();
    rip1.networks.push("192.0.2.0/24".parse().expect("prefix"));
    r1.routing.rip_processes.push(rip1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/1".into(),
        routed_iface("GigabitEthernet0/1", "192.0.2.2/30"),
    );
    r2.interfaces.insert(
        "Loopback0".into(),
        routed_iface("Loopback0", "198.51.100.2/32"),
    );
    let mut rip2 = RipProcess::new();
    rip2.networks.push("192.0.2.0/24".parse().expect("prefix"));
    rip2.networks
        .push("198.51.100.0/24".parse().expect("prefix"));
    r2.routing.rip_processes.push(rip2);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "GigabitEthernet0/1"),
        NodeInterface::new("r2", "GigabitEthernet0/1"),
    ));

    let snap = NetworkSnapshot::new()
        .with_device("r1", device_config("r1", r1))
        .with_device("r2", device_config("r2", r2))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let routes_tbl = RoutesQuestion::new()
        .with_nodes(vec!["r1".into()])
        .with_protocols(vec![RouteProtocol::Rip])
        .execute(&dp);
    assert_eq!(routes_tbl.rows().len(), 1);
    assert_eq!(
        routes_tbl.rows()[0].get("protocol"),
        Some(&AnswerValue::String("rip".into()))
    );
}
