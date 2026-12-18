//! Batfish-analogous load-balancer virtual-server configuration question
//! (`f5BigipVipConfiguration` / `a10VirtualServerConfiguration`) and VIP
//! backend reachability assertion helper.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine,
    healthy_pool_members,
};
use hier_config_ir::SnatMode;

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};
use crate::assertions::AssertionResult;
use crate::questions::disposition_name;

/// Batfish-analogous question reporting configured virtual servers (VIPs),
/// their target pools, SNAT mode, and live healthy backend members.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VirtualServersQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional VIP address filter (empty inspects all VIPs).
    pub vips: Vec<IpAddr>,
}

impl VirtualServersQuestion {
    /// Creates a new [`VirtualServersQuestion`] covering all devices and VIPs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts returned rows to the specified VIP addresses.
    #[must_use]
    pub fn with_vips(mut self, vips: Vec<IpAddr>) -> Self {
        self.vips = vips;
        self
    }

    /// Executes the virtual-servers configuration query over `dataplane` and
    /// returns a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("virtual_server", AnswerColumnType::String),
            AnswerColumn::new("vip", AnswerColumnType::String),
            AnswerColumn::new("vip_port", AnswerColumnType::Integer),
            AnswerColumn::new("protocol", AnswerColumnType::Integer),
            AnswerColumn::new("pool", AnswerColumnType::String),
            AnswerColumn::new("algorithm", AnswerColumnType::String),
            AnswerColumn::new("snat", AnswerColumnType::String),
            AnswerColumn::new("enabled", AnswerColumnType::Boolean),
            AnswerColumn::new("total_members", AnswerColumnType::Integer),
            AnswerColumn::new("healthy_members", AnswerColumnType::Integer),
            AnswerColumn::new("active_backends", AnswerColumnType::List),
            AnswerColumn::new("health_monitor", AnswerColumnType::String),
            AnswerColumn::new("source_filter_acl", AnswerColumnType::String),
        ];

        let empty_ribs = BTreeMap::new();
        let mut rows = Vec::new();

        for (device_name, device) in dataplane.snapshot().devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == device_name) {
                continue;
            }
            let device_ribs = dataplane.device_ribs(device_name).unwrap_or(&empty_ribs);

            for vs in device
                .neutral
                .virtual_servers()
                .into_iter()
                .flat_map(BTreeMap::values)
            {
                if !self.vips.is_empty() && !self.vips.contains(&vs.vip) {
                    continue;
                }
                let pool = device.neutral.lb_pools().and_then(|m| m.get(&vs.pool_name));
                let total_members = pool.map_or(0u64, |p| p.members.len() as u64);
                let healthy = healthy_pool_members(
                    &device.neutral,
                    device_ribs,
                    dataplane.tracks(),
                    &vs.pool_name,
                );
                let healthy_count = healthy.len() as u64;
                let active_backends = AnswerValue::List(
                    healthy
                        .iter()
                        .map(|m| AnswerValue::String(format!("{}:{}", m.address, m.port)))
                        .collect(),
                );
                let algorithm = pool.map_or(AnswerValue::Null, |p| {
                    AnswerValue::String(p.algorithm.as_str().to_string())
                });
                let health_monitor = pool
                    .and_then(|p| p.health_monitor.as_ref())
                    .map_or(AnswerValue::Null, |m| AnswerValue::String(m.clone()));
                let vip_port = vs
                    .vip_port
                    .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p)));
                let protocol = vs
                    .protocol
                    .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p)));

                rows.push(
                    AnswerRow::new()
                        .with_value("node", device_name.as_str())
                        .with_value("vrf", vs.vrf.as_str())
                        .with_value("virtual_server", vs.name.as_str())
                        .with_value("vip", vs.vip.to_string())
                        .with_value("vip_port", vip_port)
                        .with_value("protocol", protocol)
                        .with_value("pool", vs.pool_name.as_str())
                        .with_value("algorithm", algorithm)
                        .with_value("snat", format_snat_mode(vs.snat))
                        .with_value("enabled", vs.enabled)
                        .with_value("total_members", total_members)
                        .with_value("healthy_members", healthy_count)
                        .with_value("active_backends", active_backends)
                        .with_value("health_monitor", health_monitor)
                        .with_value("source_filter_acl", vs.source_filter_acl.clone()),
                );
            }
        }

        AnswerTable::new("virtual_servers", columns).with_rows(rows)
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
                AnswerRow::new()
                    .with_value("vip", flow.dst_ip.to_string())
                    .with_value(
                        "member_ip",
                        lb_member
                            .map_or(AnswerValue::Null, |ip| AnswerValue::String(ip.to_string())),
                    )
                    .with_value("disposition", disposition_name(trace.disposition)),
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
            failing_rows.push(
                AnswerRow::new()
                    .with_value("vip", flow.dst_ip.to_string())
                    .with_value("member_ip", ip.to_string())
                    .with_value("disposition", "not_reached"),
            );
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

fn format_snat_mode(snat: SnatMode) -> String {
    match snat {
        SnatMode::None => "none".to_string(),
        SnatMode::Automap => "automap".to_string(),
        SnatMode::Pool(addr) => format!("pool:{addr}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_dataplane::{TcpFlags, TrackEvaluator};
    use hier_config_ir::{
        Ipv4Prefix, LbAlgorithm, LoadBalancerPool, NeutralConfig, NeutralDeviceConfig,
        NeutralInterface, PoolMember, TrackKind, TrackObject, VirtualServer,
    };
    use hier_config_topology::{HostEndpoint, NetworkSnapshot};
    use std::net::Ipv4Addr;

    fn sample_lb_snapshot() -> NetworkSnapshot {
        let mut lb = NeutralConfig::new();
        lb.system.hostname = Some("lb1".to_string());

        let mut ext = NeutralInterface::new("Ethernet1");
        ext.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 24).expect("prefix"));
        lb.interfaces.insert(ext.name.clone(), ext);

        let mut int = NeutralInterface::new("Ethernet2");
        int.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 24).expect("prefix"));
        lb.interfaces.insert(int.name.clone(), int);

        lb.routing.track_objects.insert(
            1,
            TrackObject {
                id: 1,
                kind: TrackKind::IpSlaReachability {
                    sla_id: 1,
                    target: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))),
                },
                default_up: true,
            },
        );
        lb.routing.track_objects.insert(
            2,
            TrackObject {
                id: 2,
                kind: TrackKind::IpSlaReachability {
                    sla_id: 2,
                    target: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12))),
                },
                default_up: true,
            },
        );

        let mut pool = LoadBalancerPool::new("web-pool");
        pool.algorithm = LbAlgorithm::LeastConnections;
        pool.health_monitor = Some("http".to_string());
        pool.members.push(
            PoolMember::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)), 8080).with_track_id(1),
        );
        pool.members.push(
            PoolMember::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)), 8080).with_track_id(2),
        );
        lb.services_mut().lb_pools.insert(pool.name.clone(), pool);

        let mut vs = VirtualServer::new(
            "web-vip",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            "web-pool",
        );
        vs.vip_port = Some(443);
        vs.protocol = Some(6);
        vs.snat = SnatMode::Automap;
        lb.services_mut()
            .virtual_servers
            .insert(vs.name.clone(), vs);

        let mut srv1 = HostEndpoint::new("srv1", "eth0");
        srv1.ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 11), 24).expect("prefix"));
        srv1.gateway_ipv4 = Some(Ipv4Addr::new(198, 51, 100, 1));

        let mut srv2 = HostEndpoint::new("srv2", "eth0");
        srv2.ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 12), 24).expect("prefix"));
        srv2.gateway_ipv4 = Some(Ipv4Addr::new(198, 51, 100, 1));

        NetworkSnapshot::new()
            .with_device("lb1", NeutralDeviceConfig::from_model(lb))
            .with_host(srv1)
            .with_host(srv2)
    }

    #[test]
    fn virtual_servers_question_and_assertion_helper() {
        let snapshot = sample_lb_snapshot();
        let dp = Dataplane::from_snapshot(&snapshot);

        let table = VirtualServersQuestion::new()
            .with_nodes(vec!["lb1".to_string()])
            .with_vips(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))])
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

        let flow = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            ip_protocol: 6,
            src_port: 50000,
            dst_port: 443,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        };
        let b1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
        let b2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));
        let pass = assert_vip_reaches_backends(
            &dp,
            &StartLocation::interface("lb1", "Ethernet1"),
            flow,
            &[b1, b2],
        );
        assert!(pass.is_passed(), "{pass}");

        // Mark backend 2 unhealthy via TrackEvaluator override.
        let tracks = TrackEvaluator::new().with_override(2, false);
        let dp_degraded = Dataplane::from_snapshot_with_tracks(&snapshot, &tracks);
        let degraded_table = VirtualServersQuestion::new().execute(&dp_degraded);
        assert_eq!(
            degraded_table.rows()[0].get("healthy_members"),
            Some(&AnswerValue::UInt(1))
        );
        let fail = assert_vip_reaches_backends(
            &dp_degraded,
            &StartLocation::interface("lb1", "Ethernet1"),
            flow,
            &[b1, b2],
        );
        assert!(fail.is_failed(), "{fail}");
        let pass_b1 = assert_vip_reaches_backends(
            &dp_degraded,
            &StartLocation::interface("lb1", "Ethernet1"),
            flow,
            &[b1],
        );
        assert!(pass_b1.is_passed(), "{pass_b1}");
    }
}
