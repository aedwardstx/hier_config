//! Topology-wide NAT (SNAT, DNAT, NAT64, NAT66, L4 port-forwarding) and
//! optional load-balancer VIP (`virtual_servers`) query question.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{DEFAULT_VRF, IpPrefix, NatDirection, NatKind, NatRule};
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};

/// Topology-wide question returning all configured NAT rules (IPv4, IPv6,
/// NAT64, NAT66, and L4 port-forwarding) and, optionally, load-balancer
/// destination-translation VIPs (`virtual_servers`) across a [`NetworkSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatRulesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional direction filter (`None` returns both SNAT and DNAT).
    pub direction: Option<NatDirection>,
    /// Whether to also include standalone load-balancer `virtual_servers` as
    /// destination-NAT rows (defaults to `true`; same-named `NatRule` DNATs
    /// such as `FortiOS` port-forwarding VIPs are not duplicated).
    pub include_virtual_servers: bool,
}

impl Default for NatRulesQuestion {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            direction: None,
            include_virtual_servers: true,
        }
    }
}

impl NatRulesQuestion {
    /// Creates a new [`NatRulesQuestion`] covering all devices, directions, and VIPs.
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

    /// Restricts returned rows to a single [`NatDirection`] (`Source` or `Destination`).
    #[must_use]
    pub const fn with_direction(mut self, direction: NatDirection) -> Self {
        self.direction = Some(direction);
        self
    }

    /// Controls whether standalone load-balancer `virtual_servers` are included
    /// as destination-translation rows.
    #[must_use]
    pub const fn with_include_virtual_servers(mut self, include: bool) -> Self {
        self.include_virtual_servers = include;
        self
    }

    /// Executes the topology-wide NAT query over `snapshot`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("name", AnswerColumnType::String),
            AnswerColumn::new("source", AnswerColumnType::String),
            AnswerColumn::new("direction", AnswerColumnType::String),
            AnswerColumn::new("kind", AnswerColumnType::String),
            AnswerColumn::new("address_family", AnswerColumnType::String),
            AnswerColumn::new("match_prefix", AnswerColumnType::String),
            AnswerColumn::new("translated_prefix", AnswerColumnType::String),
            AnswerColumn::new("ip_protocol", AnswerColumnType::Integer),
            AnswerColumn::new("match_port", AnswerColumnType::Integer),
            AnswerColumn::new("translated_port", AnswerColumnType::Integer),
            AnswerColumn::new("match_acl", AnswerColumnType::String),
            AnswerColumn::new("pool_name", AnswerColumnType::String),
            AnswerColumn::new("overload", AnswerColumnType::Boolean),
        ];

        let mut rows = Vec::new();
        for (device_name, device) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == device_name) {
                continue;
            }
            let mut seen_dnat_names: BTreeSet<&str> = BTreeSet::new();

            for rule in device.neutral.nat_rules() {
                if self.direction.is_some_and(|dir| rule.direction != dir) {
                    continue;
                }
                if rule.direction == NatDirection::Destination {
                    seen_dnat_names.insert(rule.name.as_str());
                }
                rows.push(nat_rule_row(device_name, rule));
            }

            if self.include_virtual_servers
                && self
                    .direction
                    .is_none_or(|dir| dir == NatDirection::Destination)
            {
                for vs in device
                    .neutral
                    .virtual_servers()
                    .into_iter()
                    .flat_map(BTreeMap::values)
                {
                    if seen_dnat_names.contains(vs.name.as_str()) {
                        continue;
                    }
                    let pool = device.neutral.lb_pools().and_then(|m| m.get(&vs.pool_name));
                    let first_member = pool.and_then(|p| p.members.first());
                    let vip_pfx = format_host_prefix(vs.vip);
                    let (translated_pfx, af, translated_port) = match first_member {
                        Some(m) => (
                            AnswerValue::String(format_host_prefix(m.address)),
                            classify_ip_pair(vs.vip, m.address),
                            if m.port > 0 {
                                AnswerValue::UInt(u64::from(m.port))
                            } else {
                                AnswerValue::Null
                            },
                        ),
                        None => (
                            AnswerValue::Null,
                            if vs.vip.is_ipv6() { "ipv6" } else { "ipv4" },
                            AnswerValue::Null,
                        ),
                    };

                    rows.push(
                        AnswerRow::new()
                            .with_value("node", device_name.as_str())
                            .with_value("vrf", vs.vrf.as_str())
                            .with_value("interface", AnswerValue::Null)
                            .with_value("name", vs.name.as_str())
                            .with_value("source", "virtual_server")
                            .with_value("direction", "destination")
                            .with_value("kind", "virtual_server")
                            .with_value("address_family", af)
                            .with_value("match_prefix", vip_pfx)
                            .with_value("translated_prefix", translated_pfx)
                            .with_value(
                                "ip_protocol",
                                vs.protocol
                                    .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
                            )
                            .with_value(
                                "match_port",
                                vs.vip_port
                                    .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
                            )
                            .with_value("translated_port", translated_port)
                            .with_value(
                                "match_acl",
                                vs.source_filter_acl
                                    .as_deref()
                                    .map_or(AnswerValue::Null, |a| AnswerValue::String(a.into())),
                            )
                            .with_value("pool_name", vs.pool_name.as_str())
                            .with_value("overload", vs.vip_port.is_some()),
                    );
                }
            }
        }

        AnswerTable::from_sorted_rows("nat_rules", columns, rows)
    }
}

fn nat_rule_row(device_name: &str, rule: &NatRule) -> AnswerRow {
    let direction = match rule.direction {
        NatDirection::Source => "source",
        NatDirection::Destination => "destination",
    };
    let kind = match rule.kind {
        NatKind::Static => "static",
        NatKind::DynamicPool => "dynamic_pool",
    };
    AnswerRow::new()
        .with_value("node", device_name)
        .with_value("vrf", rule.vrf.as_deref().unwrap_or(DEFAULT_VRF))
        .with_value(
            "interface",
            rule.interface
                .as_deref()
                .map_or(AnswerValue::Null, |i| AnswerValue::String(i.into())),
        )
        .with_value("name", rule.name.as_str())
        .with_value("source", "nat_rule")
        .with_value("direction", direction)
        .with_value("kind", kind)
        .with_value("address_family", classify_rule_af(rule))
        .with_value(
            "match_prefix",
            rule.match_prefix
                .map_or(AnswerValue::Null, |p| AnswerValue::String(p.to_string())),
        )
        .with_value(
            "translated_prefix",
            rule.translated_prefix
                .map_or(AnswerValue::Null, |p| AnswerValue::String(p.to_string())),
        )
        .with_value(
            "ip_protocol",
            rule.ip_protocol
                .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
        )
        .with_value(
            "match_port",
            rule.match_port
                .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
        )
        .with_value(
            "translated_port",
            rule.translated_port
                .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
        )
        .with_value(
            "match_acl",
            rule.match_acl
                .as_deref()
                .map_or(AnswerValue::Null, |a| AnswerValue::String(a.into())),
        )
        .with_value(
            "pool_name",
            rule.pool_name
                .as_deref()
                .map_or(AnswerValue::Null, |p| AnswerValue::String(p.into())),
        )
        .with_value("overload", rule.overload)
}

const fn classify_rule_af(rule: &NatRule) -> &'static str {
    match (rule.match_prefix, rule.translated_prefix) {
        (Some(IpPrefix::V6(_)), Some(IpPrefix::V4(_))) => "nat64",
        (Some(IpPrefix::V4(_)), Some(IpPrefix::V6(_))) => "nat46",
        (Some(IpPrefix::V6(_)) | None, Some(IpPrefix::V6(_))) | (Some(IpPrefix::V6(_)), None) => {
            "ipv6"
        }
        (Some(IpPrefix::V4(_)) | None, Some(IpPrefix::V4(_))) | (Some(IpPrefix::V4(_)), None) => {
            "ipv4"
        }
        (None, None) => "dynamic",
    }
}

const fn classify_ip_pair(orig: IpAddr, translated: IpAddr) -> &'static str {
    match (orig, translated) {
        (IpAddr::V6(_), IpAddr::V4(_)) => "nat64",
        (IpAddr::V4(_), IpAddr::V6(_)) => "nat46",
        (IpAddr::V6(_), IpAddr::V6(_)) => "ipv6",
        (IpAddr::V4(_), IpAddr::V4(_)) => "ipv4",
    }
}

fn format_host_prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    }
}
