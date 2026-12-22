//! Integration tests for [`EigrpEdgesQuestion`], [`EdgeType::Eigrp`], and
//! [`RoutesQuestion`] protocol reporting for EIGRP and RIP.
//!
//! All IPv4 addresses strictly use RFC 5737 documentation ranges.

use crate::common::{
    assert_row_vals, col_names, named_config, routed_iface as common_routed_iface, row_str,
    snap_from_models, svec, v4_str,
};
use hier_config_dataplane::Dataplane;
use hier_config_ir::{DEFAULT_VRF, EigrpNetwork, EigrpProcess, NeutralConfig, RipProcess};
use hier_config_questions_core::{
    AnswerValue, EdgeType, EdgesQuestion, EigrpEdgesQuestion, RoutesQuestion,
};
use hier_config_route_arena::RouteProtocol;
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

fn two_router_l1_snap(r1: NeutralConfig, r2: NeutralConfig) -> NetworkSnapshot {
    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "GigabitEthernet0/1"),
        NodeInterface::new("r2", "GigabitEthernet0/1"),
    ));
    snap_from_models([("r1", r1), ("r2", r2)]).with_layer1(l1)
}

fn router_with_ifaces(hostname: &str, ifaces: &[(&str, &str)]) -> NeutralConfig {
    let mut cfg = named_config(hostname);
    for &(name, cidr) in ifaces {
        cfg.interfaces
            .insert(name.into(), common_routed_iface(name, cidr, None));
    }
    cfg
}

#[test]
fn eigrp_edges_question_and_edges_question_edge_type_eigrp() {
    let mut r1 = router_with_ifaces("r1", &[("GigabitEthernet0/1", "192.0.2.1/30")]);
    let mut e1 = EigrpProcess::new(100);
    e1.networks.push(EigrpNetwork::new(v4_str("192.0.2.0/24")));
    r1.routing_mut().eigrp_processes.push(e1);

    let mut r2 = router_with_ifaces(
        "r2",
        &[
            ("GigabitEthernet0/1", "192.0.2.2/30"),
            ("Loopback0", "203.0.113.2/32"),
        ],
    );
    let mut e2 = EigrpProcess::new(100);
    for p in ["192.0.2.0/24", "203.0.113.2/32"] {
        e2.networks.push(EigrpNetwork::new(v4_str(p)));
    }
    r2.routing_mut().eigrp_processes.push(e2);

    let snap = two_router_l1_snap(r1, r2);
    let dp = Dataplane::from_snapshot(&snap);

    let tbl = EigrpEdgesQuestion::new().execute(&dp);
    assert_eq!(
        col_names(&tbl),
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
    assert_row_vals(
        &tbl.rows()[0],
        &[
            ("Interface", "r1[GigabitEthernet0/1]".into()),
            ("IP", "192.0.2.1".into()),
            ("Remote_Interface", "r2[GigabitEthernet0/1]".into()),
            ("Remote_IP", "192.0.2.2".into()),
            ("ASN", AnswerValue::from(100_i64)),
            ("VRF", DEFAULT_VRF.into()),
        ],
    );

    assert_eq!(
        EdgesQuestion::new(EdgeType::Eigrp).execute_dataplane(&dp),
        tbl
    );
    assert_eq!(EdgesQuestion::new(EdgeType::Eigrp).execute(&snap), tbl);
    assert_eq!(
        EigrpEdgesQuestion::new()
            .with_nodes(svec(&["r99"]))
            .execute(&dp)
            .rows(),
        []
    );

    let routes_tbl = RoutesQuestion::new()
        .with_nodes(svec(&["r1"]))
        .with_protocols(vec![RouteProtocol::EigrpInternal])
        .execute(&dp);
    assert_eq!(routes_tbl.rows().len(), 1);
    assert_eq!(
        row_str(&routes_tbl.rows()[0], "protocol"),
        Some("eigrp_internal")
    );
}

#[test]
fn routes_question_reports_rip_protocol() {
    let mut r1 = router_with_ifaces("r1", &[("GigabitEthernet0/1", "192.0.2.1/30")]);
    let mut rip1 = RipProcess::new();
    rip1.networks.push(v4_str("192.0.2.0/24"));
    r1.routing_mut().rip_processes.push(rip1);

    let mut r2 = router_with_ifaces(
        "r2",
        &[
            ("GigabitEthernet0/1", "192.0.2.2/30"),
            ("Loopback0", "198.51.100.2/32"),
        ],
    );
    let mut rip2 = RipProcess::new();
    for p in ["192.0.2.0/24", "198.51.100.0/24"] {
        rip2.networks.push(v4_str(p));
    }
    r2.routing_mut().rip_processes.push(rip2);

    let dp = Dataplane::from_snapshot(&two_router_l1_snap(r1, r2));
    let routes_tbl = RoutesQuestion::new()
        .with_nodes(svec(&["r1"]))
        .with_protocols(vec![RouteProtocol::Rip])
        .execute(&dp);
    assert_eq!(routes_tbl.rows().len(), 1);
    assert_eq!(row_str(&routes_tbl.rows()[0], "protocol"), Some("rip"));
}
