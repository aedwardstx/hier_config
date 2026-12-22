//! Topology-wide NAT (SNAT, DNAT, NAT64, NAT66, L4 port-forwarding) and
//! optional load-balancer VIP (`virtual_servers`) query question.

use hier_config_questions_core::{answer_columns, answer_row, impl_question_builders};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{DEFAULT_VRF, IpPrefix, NatDirection, NatKind, NatRule};
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerRow, AnswerTable, AnswerValue};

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

impl_question_builders!(NatRulesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    const_some direction: NatDirection => with_direction,
    const_set include_virtual_servers: bool => with_include_virtual_servers,
});

impl NatRulesQuestion {
    /// Executes the topology-wide NAT query over `snapshot`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "interface": Str, "name": Str, "source": Str,
            "direction": Str, "kind": Str, "address_family": Str, "match_prefix": Str,
            "translated_prefix": Str, "ip_protocol": Int, "match_port": Int,
            "translated_port": Int, "match_acl": Str, "pool_name": Str,
            "overload": Bool,
        };

        let mut rows = Vec::new();
        for (device_name, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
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
                        answer_row! {
                            "node" => device_name.as_str(), "vrf" => vs.vrf.as_str(),
                            "interface" => AnswerValue::Null,
                            "name" => vs.name.as_str(), "source" => "virtual_server",
                            "direction" => "destination", "kind" => "virtual_server",
                            "address_family" => af, "match_prefix" => vip_pfx,
                            "translated_prefix" => translated_pfx,
                            "ip_protocol" => vs.protocol .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
                            "match_port" => vs.vip_port .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
                            "translated_port" => translated_port,
                            "match_acl" => vs.source_filter_acl .as_deref() .map_or(AnswerValue::Null, |a| AnswerValue::String(a.into())),
                            "pool_name" => vs.pool_name.as_str(),
                            "overload" => vs.vip_port.is_some(),
                        },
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
    answer_row! {
        "node" => device_name, "vrf" => rule.vrf.as_deref().unwrap_or(DEFAULT_VRF),
        "interface" => rule.interface .as_deref() .map_or(AnswerValue::Null, |i| AnswerValue::String(i.into())),
        "name" => rule.name.as_str(), "source" => "nat_rule",
        "direction" => direction, "kind" => kind,
        "address_family" => classify_rule_af(rule),
        "match_prefix" => rule.match_prefix .map_or(AnswerValue::Null, |p| AnswerValue::String(p.to_string())),
        "translated_prefix" => rule.translated_prefix .map_or(AnswerValue::Null, |p| AnswerValue::String(p.to_string())),
        "ip_protocol" => rule.ip_protocol .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
        "match_port" => rule.match_port .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
        "translated_port" => rule.translated_port .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
        "match_acl" => rule.match_acl .as_deref() .map_or(AnswerValue::Null, |a| AnswerValue::String(a.into())),
        "pool_name" => rule.pool_name .as_deref() .map_or(AnswerValue::Null, |p| AnswerValue::String(p.into())),
        "overload" => rule.overload,
    }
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
