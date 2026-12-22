//! Batfish-analogous load-balancer virtual-server configuration question
//! (`f5BigipVipConfiguration` / `a10VirtualServerConfiguration`) and VIP
//! backend reachability assertion helper.

use hier_config_questions_core::{answer_row, define_table_question};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_dataplane::{
    Dataplane, FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine, healthy_pool_members,
};
use hier_config_symbolic::Flow;

use crate::answer::AnswerValue;
use crate::assertions::AssertionResult;
use crate::dsl::{filtered_devices, format_snat_mode};
use crate::questions::disposition_name;

define_table_question! {
    /// Batfish-analogous question reporting configured virtual servers (VIPs),
    /// their target pools, SNAT mode, and live healthy backend members.
    pub struct VirtualServersQuestion {
        /// Optional device name filter (empty inspects all devices).
        nodes: Vec<String> => set with_nodes,
        /// Optional VIP address filter (empty inspects all VIPs).
        vips: Vec<IpAddr> => set with_vips,
    }
    table = "virtual_servers",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "vrf": Str, "virtual_server": Str, "vip": Str,
        "vip_port": Int, "protocol": Int, "pool": Str, "algorithm": Str,
        "snat": Str, "enabled": Bool, "total_members": Int,
        "healthy_members": Int, "active_backends": List, "health_monitor": Str,
        "source_filter_acl": Str,
    },
    rows(rows) {
        let empty_ribs = BTreeMap::new();
        for (device_name, device) in filtered_devices(dataplane.snapshot(), &self.nodes) {
            let device_ribs = dataplane.device_ribs(device_name).unwrap_or(&empty_ribs);
            for vs in device.neutral.virtual_servers().into_iter().flat_map(BTreeMap::values) {
                if !self.vips.is_empty() && !self.vips.contains(&vs.vip) { continue; }
                let pool = device.neutral.lb_pools().and_then(|m| m.get(&vs.pool_name));
                let healthy = healthy_pool_members(&device.neutral, device_ribs, dataplane.tracks(), &vs.pool_name);
                rows.push(answer_row! {
                    "node" => device_name.as_str(), "vrf" => vs.vrf.as_str(),
                    "virtual_server" => vs.name.as_str(), "vip" => vs.vip.to_string(),
                    "vip_port" => vs.vip_port.map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
                    "protocol" => vs.protocol.map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
                    "pool" => vs.pool_name.as_str(),
                    "algorithm" => pool.map_or(AnswerValue::Null, |p| AnswerValue::String(p.algorithm.as_str().to_string())),
                    "snat" => format_snat_mode(vs.snat), "enabled" => vs.enabled,
                    "total_members" => pool.map_or(0u64, |p| p.members.len() as u64),
                    "healthy_members" => healthy.len() as u64,
                    "active_backends" => crate::dsl::str_list(healthy.iter().map(|m| format!("{}:{}", m.address, m.port))),
                    "health_monitor" => pool.and_then(|p| p.health_monitor.as_ref()).map_or(AnswerValue::Null, |m| AnswerValue::String(m.clone())),
                    "source_filter_acl" => vs.source_filter_acl.clone(),
                });
            }
        }
    }
}

/// Asserts that tracing `flow` from `start` through `dataplane` load-balances
/// and successfully delivers (`FlowDisposition::Accepted`) traffic to every IP
/// address listed in `expected_backends`, with zero failed trace branches.
#[must_use]
pub fn assert_vip_reaches_backends(
    dataplane: &Dataplane,
    start: &StartLocation,
    flow: Flow,
    expected_backends: &[IpAddr],
) -> AssertionResult {
    let traces = TracerouteEngine::new(dataplane).trace(start, flow);
    if traces.is_empty() {
        return AssertionResult::fail(
            "assert_vip_reaches_backends",
            "traceroute returned 0 traces",
            Vec::new(),
        );
    }

    let mut reached_backends: BTreeSet<IpAddr> = BTreeSet::new();
    let mut failing_rows = Vec::new();

    for trace in &traces {
        let lb_member = trace.hops.iter().find_map(|hop| {
            hop.steps.iter().find_map(|step| match step {
                TraceHopStep::LoadBalanced { member_ip, .. } => Some(*member_ip),
                _ => None,
            })
        });

        if trace.disposition == FlowDisposition::Accepted {
            if let Some(member_ip) = lb_member {
                reached_backends.insert(member_ip);
            }
        } else {
            failing_rows.push(
                answer_row! {
                    "vip" => flow.dst_ip.to_string(),
                    "member_ip" => lb_member .map_or(AnswerValue::Null, |ip| AnswerValue::String(ip.to_string())),
                    "disposition" => disposition_name(trace.disposition),
                },
            );
        }
    }

    let missing: Vec<IpAddr> = expected_backends
        .iter()
        .copied()
        .filter(|ip| !reached_backends.contains(ip))
        .collect();

    if !failing_rows.is_empty() || !missing.is_empty() {
        for ip in &missing {
            failing_rows.push(answer_row! {
                "vip" => flow.dst_ip.to_string(), "member_ip" => ip.to_string(),
                "disposition" => "not_reached",
            });
        }
        return AssertionResult::fail(
            "assert_vip_reaches_backends",
            format!(
                "VIP {} failed backend reachability: {} missing backend(s), {} non-accepted trace(s)",
                flow.dst_ip,
                missing.len(),
                failing_rows.len().saturating_sub(missing.len()),
            ),
            failing_rows,
        );
    }

    AssertionResult::pass(
        "assert_vip_reaches_backends",
        format!(
            "VIP {} reached all {} expected backend(s) with disposition 'accepted'",
            flow.dst_ip,
            expected_backends.len()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{add_v4_iface, cfg, tcp_flow, v4_ip, v4_pfx};
    use hier_config_ir::{
        LbAlgorithm, LoadBalancerPool, NeutralDeviceConfig, PoolMember, SnatMode, TrackKind,
        TrackObject, VirtualServer,
    };
    use hier_config_route_arena::TrackEvaluator;
    use hier_config_symbolic::TcpFlags;
    use hier_config_topology::{HostEndpoint, NetworkSnapshot};
    use std::net::Ipv4Addr;

    fn sample_lb_snapshot() -> NetworkSnapshot {
        let mut lb = cfg("lb1");
        add_v4_iface(&mut lb, "Ethernet1", "203.0.113.1/24");
        add_v4_iface(&mut lb, "Ethernet2", "198.51.100.1/24");

        let mut pool = LoadBalancerPool::new("web-pool");
        pool.algorithm = LbAlgorithm::LeastConnections;
        pool.health_monitor = Some("http".to_string());
        for (id, ip) in [(1_u32, "198.51.100.11"), (2, "198.51.100.12")] {
            lb.routing_mut().track_objects.insert(
                id,
                TrackObject {
                    id,
                    kind: TrackKind::IpSlaReachability {
                        sla_id: id,
                        target: Some(v4_ip(ip)),
                    },
                    default_up: true,
                },
            );
            pool.members
                .push(PoolMember::new(v4_ip(ip), 8080).with_track_id(id));
        }
        lb.services_mut().lb_pools.insert(pool.name.clone(), pool);

        let mut vs = VirtualServer::new("web-vip", v4_ip("203.0.113.10"), "web-pool");
        vs.vip_port = Some(443);
        vs.protocol = Some(6);
        vs.snat = SnatMode::Automap;
        lb.services_mut()
            .virtual_servers
            .insert(vs.name.clone(), vs);

        NetworkSnapshot::new()
            .with_device("lb1", NeutralDeviceConfig::from_model(lb))
            .with_host(
                HostEndpoint::new("srv1", "eth0")
                    .with_ipv4(v4_pfx("198.51.100.11/24"))
                    .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1)),
            )
            .with_host(
                HostEndpoint::new("srv2", "eth0")
                    .with_ipv4(v4_pfx("198.51.100.12/24"))
                    .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1)),
            )
    }

    #[test]
    fn virtual_servers_question_and_assertion_helper() {
        let snapshot = sample_lb_snapshot();
        let dp = Dataplane::from_snapshot(&snapshot);

        let table = VirtualServersQuestion::new()
            .with_nodes(vec!["lb1".to_string()])
            .with_vips(vec![v4_ip("203.0.113.10")])
            .execute(&dp);
        assert_eq!(table.len(), 1);
        let row = &table.rows()[0];
        assert_eq!(
            row.get("virtual_server").and_then(AnswerValue::as_str),
            Some("web-vip")
        );
        assert_eq!(
            row.get("snat").and_then(AnswerValue::as_str),
            Some("automap")
        );
        assert_eq!(row.get("total_members"), Some(&AnswerValue::UInt(2)));
        assert_eq!(row.get("healthy_members"), Some(&AnswerValue::UInt(2)));

        let flow = tcp_flow("192.0.2.50", "203.0.113.10", 50000, 443, TcpFlags::NONE);
        let (b1, b2) = (v4_ip("198.51.100.11"), v4_ip("198.51.100.12"));
        let start = StartLocation::interface("lb1", "Ethernet1");
        let pass = assert_vip_reaches_backends(&dp, &start, flow, &[b1, b2]);
        assert!(pass.is_passed(), "{pass}");

        let tracks = TrackEvaluator::new().with_override(2, false);
        let dp_degraded = Dataplane::from_snapshot_with_tracks(&snapshot, &tracks);
        assert_eq!(
            VirtualServersQuestion::new().execute(&dp_degraded).rows()[0].get("healthy_members"),
            Some(&AnswerValue::UInt(1))
        );
        let fail = assert_vip_reaches_backends(&dp_degraded, &start, flow, &[b1, b2]);
        assert!(fail.is_failed(), "{fail}");
        let pass_b1 = assert_vip_reaches_backends(&dp_degraded, &start, flow, &[b1]);
        assert!(pass_b1.is_passed(), "{pass_b1}");
    }
}
