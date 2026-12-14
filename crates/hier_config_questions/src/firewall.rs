//! Firewall security-zone policy inventory question ([`ZonePoliciesQuestion`]) and
//! stateful bidirectional reachability assertion helper
//! ([`assert_stateful_bidirectional_reachability`]).

use hier_config_dataplane::{Dataplane, Flow, StartLocation, TracerouteEngine};
use hier_config_ir::AclAction;
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};
use crate::assertions::AssertionResult;
use crate::questions::disposition_name;

const fn action_name(action: AclAction) -> &'static str {
    match action {
        AclAction::Permit => "permit",
        AclAction::Deny => "deny",
    }
}

/// Tabular verification question listing modeled security-zone firewall policy rules
/// across devices in a [`NetworkSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZonePoliciesQuestion {
    /// Restrict output to matching device names (empty includes all devices).
    pub nodes: Vec<String>,
    /// Restrict output to rules matching at least one of these source zones (empty includes all).
    pub src_zones: Vec<String>,
    /// Restrict output to rules matching at least one of these destination zones (empty includes all).
    pub dst_zones: Vec<String>,
    /// Restrict output to rules with one of these actions (empty includes all).
    pub actions: Vec<AclAction>,
}

impl ZonePoliciesQuestion {
    /// Creates an unfiltered [`ZonePoliciesQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts results to `node`.
    #[must_use]
    pub fn with_node(mut self, node: impl Into<String>) -> Self {
        self.nodes.push(node.into());
        self
    }

    /// Restricts results to rules matching source zone `zone`.
    #[must_use]
    pub fn with_src_zone(mut self, zone: impl Into<String>) -> Self {
        self.src_zones.push(zone.into());
        self
    }

    /// Restricts results to rules matching destination zone `zone`.
    #[must_use]
    pub fn with_dst_zone(mut self, zone: impl Into<String>) -> Self {
        self.dst_zones.push(zone.into());
        self
    }

    /// Restricts results to rules with `action`.
    #[must_use]
    pub fn with_action(mut self, action: AclAction) -> Self {
        self.actions.push(action);
        self
    }

    /// Executes the question against `snapshot`, returning a deterministic [`AnswerTable`].
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("rule_index", AnswerColumnType::Integer),
            AnswerColumn::new("rule_name", AnswerColumnType::String),
            AnswerColumn::new("src_zones", AnswerColumnType::List),
            AnswerColumn::new("dst_zones", AnswerColumnType::List),
            AnswerColumn::new("src_prefixes", AnswerColumnType::List),
            AnswerColumn::new("dst_prefixes", AnswerColumnType::List),
            AnswerColumn::new("applications", AnswerColumnType::List),
            AnswerColumn::new("action", AnswerColumnType::String),
            AnswerColumn::new("stateful", AnswerColumnType::Boolean),
            AnswerColumn::new("log", AnswerColumnType::Boolean),
        ];

        let mut rows = Vec::new();
        for (node_name, device) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node_name) {
                continue;
            }
            for (idx, rule) in device.model.zone_policies.iter().enumerate() {
                if !self.actions.is_empty() && !self.actions.contains(&rule.action) {
                    continue;
                }
                if !self.src_zones.is_empty()
                    && !rule.src_zones.is_empty()
                    && !self.src_zones.iter().any(|z| rule.src_zones.contains(z))
                {
                    continue;
                }
                if !self.dst_zones.is_empty()
                    && !rule.dst_zones.is_empty()
                    && !self.dst_zones.iter().any(|z| rule.dst_zones.contains(z))
                {
                    continue;
                }

                let src_zones: Vec<AnswerValue> = rule
                    .src_zones
                    .iter()
                    .map(|z| AnswerValue::from(z.clone()))
                    .collect();
                let dst_zones: Vec<AnswerValue> = rule
                    .dst_zones
                    .iter()
                    .map(|z| AnswerValue::from(z.clone()))
                    .collect();
                let src_prefixes: Vec<AnswerValue> = rule
                    .src_prefixes
                    .iter()
                    .map(|p| AnswerValue::from(p.to_string()))
                    .collect();
                let dst_prefixes: Vec<AnswerValue> = rule
                    .dst_prefixes
                    .iter()
                    .map(|p| AnswerValue::from(p.to_string()))
                    .collect();
                let applications: Vec<AnswerValue> = rule
                    .applications
                    .iter()
                    .map(|a| AnswerValue::from(a.clone()))
                    .collect();

                rows.push(
                    AnswerRow::new()
                        .with_value("node", node_name.clone())
                        .with_value("rule_index", idx)
                        .with_value("rule_name", rule.name.clone())
                        .with_value("src_zones", AnswerValue::List(src_zones))
                        .with_value("dst_zones", AnswerValue::List(dst_zones))
                        .with_value("src_prefixes", AnswerValue::List(src_prefixes))
                        .with_value("dst_prefixes", AnswerValue::List(dst_prefixes))
                        .with_value("applications", AnswerValue::List(applications))
                        .with_value("action", action_name(rule.action))
                        .with_value("stateful", rule.stateful)
                        .with_value("log", rule.log),
                );
            }
        }

        AnswerTable::new("zone_policies", columns).with_rows(rows)
    }
}

/// Asserts that `flow` originating at `start` succeeds in the forward direction AND
/// that its return flow succeeds using stateful firewall sessions installed along the
/// forward path.
pub fn assert_stateful_bidirectional_reachability(
    dataplane: &Dataplane,
    start: &StartLocation,
    flow: Flow,
) -> AssertionResult {
    let engine = TracerouteEngine::new(dataplane);
    let results = engine.trace_bidirectional(start, flow);

    if results.is_empty() {
        return AssertionResult::fail(
            "assert_stateful_bidirectional_reachability",
            "no forward traces were produced",
            Vec::new(),
        );
    }

    let mut failing_rows = Vec::new();
    let mut total_pairs = 0usize;

    for bt in &results {
        if !bt.forward_trace.disposition.is_successful() {
            total_pairs += 1;
            failing_rows.push(
                AnswerRow::new()
                    .with_value(
                        "forward_disposition",
                        disposition_name(bt.forward_trace.disposition),
                    )
                    .with_value("reverse_disposition", AnswerValue::Null)
                    .with_value("sessions_created", bt.sessions.len()),
            );
            continue;
        }
        if bt.reverse_traces.is_empty() {
            total_pairs += 1;
            failing_rows.push(
                AnswerRow::new()
                    .with_value(
                        "forward_disposition",
                        disposition_name(bt.forward_trace.disposition),
                    )
                    .with_value("reverse_disposition", AnswerValue::Null)
                    .with_value("sessions_created", bt.sessions.len()),
            );
            continue;
        }
        for rev in &bt.reverse_traces {
            total_pairs += 1;
            if !rev.disposition.is_successful() {
                failing_rows.push(
                    AnswerRow::new()
                        .with_value(
                            "forward_disposition",
                            disposition_name(bt.forward_trace.disposition),
                        )
                        .with_value("reverse_disposition", disposition_name(rev.disposition))
                        .with_value("sessions_created", bt.sessions.len()),
                );
            }
        }
    }

    if failing_rows.is_empty() {
        AssertionResult::pass(
            "assert_stateful_bidirectional_reachability",
            format!("all {total_pairs} stateful bidirectional flow pair(s) succeeded"),
        )
    } else {
        AssertionResult::fail(
            "assert_stateful_bidirectional_reachability",
            format!(
                "{} of {total_pairs} stateful bidirectional flow pair(s) failed",
                failing_rows.len()
            ),
            failing_rows,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_dataplane::TcpFlags;
    use hier_config_ir::{
        IpPrefix, IpProtocol, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
        PortRange, SecurityZone, ZonePolicyRule,
    };
    use hier_config_topology::HostEndpoint;
    use std::net::{IpAddr, Ipv4Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Prefix {
        Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("prefix")
    }

    fn build_snapshot() -> NetworkSnapshot {
        let mut fw = NeutralConfig::new();
        let mut p1 = NeutralInterface::new("port1");
        p1.ipv4_addresses.push(v4(192, 0, 2, 1, 24));
        fw.interfaces.insert("port1".to_string(), p1);

        let mut p2 = NeutralInterface::new("port2");
        p2.ipv4_addresses.push(v4(198, 51, 100, 1, 24));
        fw.interfaces.insert("port2".to_string(), p2);

        fw.security_zones.insert(
            "trust".to_string(),
            SecurityZone::new("trust").with_interface("port1"),
        );
        fw.security_zones.insert(
            "untrust".to_string(),
            SecurityZone::new("untrust").with_interface("port2"),
        );
        std::sync::Arc::make_mut(&mut fw.zone_policies).push(
            ZonePolicyRule::new("allow-https", AclAction::Permit)
                .with_src_zone("trust")
                .with_dst_zone("untrust")
                .with_src_prefix(IpPrefix::V4(v4(192, 0, 2, 0, 24)))
                .with_dst_prefix(IpPrefix::V4(v4(198, 51, 100, 0, 24)))
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(PortRange::single(443))
                .with_application("HTTPS")
                .with_log(true),
        );
        std::sync::Arc::make_mut(&mut fw.zone_policies).push(
            ZonePolicyRule::new("deny-all", AclAction::Deny)
                .with_src_zone("untrust")
                .with_dst_zone("trust"),
        );

        NetworkSnapshot::new()
            .with_device("fw1", NeutralDeviceConfig::from_model(fw))
            .with_host(
                HostEndpoint::new("client", "eth0")
                    .with_ipv4(v4(192, 0, 2, 10, 24))
                    .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            )
            .with_host(
                HostEndpoint::new("server", "eth0")
                    .with_ipv4(v4(198, 51, 100, 10, 24))
                    .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1)),
            )
    }

    #[test]
    fn zone_policies_question_filters_and_formats_rows() {
        let snap = build_snapshot();
        let all = ZonePoliciesQuestion::new().execute(&snap);
        assert_eq!(all.question(), "zone_policies");
        assert_eq!(all.len(), 2);

        let filtered = ZonePoliciesQuestion::new()
            .with_node("fw1")
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_action(AclAction::Permit)
            .execute(&snap);
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered.rows()[0]
                .get("rule_name")
                .and_then(AnswerValue::as_str),
            Some("allow-https")
        );
        assert_eq!(
            filtered.rows()[0]
                .get("action")
                .and_then(AnswerValue::as_str),
            Some("permit")
        );
    }

    #[test]
    fn assert_stateful_bidirectional_reachability_passes_and_fails() {
        let snap = build_snapshot();
        let dp = Dataplane::from_snapshot(&snap);

        let https = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            ip_protocol: 6,
            src_port: 50000,
            dst_port: 443,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
        };
        let pass = assert_stateful_bidirectional_reachability(
            &dp,
            &StartLocation::node_vrf("client", "default"),
            https,
        );
        assert!(pass.is_passed(), "expected pass: {pass}");

        // Unsolicited from server -> client fails forward direction.
        let unsolicited = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            ip_protocol: 6,
            src_port: 50001,
            dst_port: 443,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
        };
        let fail = assert_stateful_bidirectional_reachability(
            &dp,
            &StartLocation::node_vrf("server", "default"),
            unsolicited,
        );
        assert!(fail.is_failed(), "expected fail: {fail}");
        assert_eq!(fail.failing_rows.len(), 1);
    }
}
