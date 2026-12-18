#![allow(clippy::doc_markdown)]
//! Ring 1b & Ring 2 verification questions:
//! - [`ManagementPostureQuestion`] — security & operational hygiene across SSH, VTY,
//!   HTTP/HTTPS APIs, SNMPv2c/v3, NTP, syslog, AAA, and CoPP (zero secret leakage).
//! - [`TelemetryAndFlowQuestion`] — inventory of programmatic APIs, NetFlow/IPFIX/sFlow
//!   exporters, streaming telemetry subscriptions, and Ring 2 telemetry agents.
//! - [`VendorExtensionsQuestion`] — inventory of Ring 2 [`hier_config_ir::VendorExtension`]
//!   stanzas with cross-vendor portability disposition (`mapped_equivalent`,
//!   `safe_target_default_drop`, `manual_hardware_review`).

use hier_config_ir::{ManagementApiKind, SnmpV3SecurityLevel};
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable};

/// Evaluates Ring 1b management-plane security & operational posture across all devices.
#[derive(Debug, Clone, Default)]
pub struct ManagementPostureQuestion {
    /// Optional device-name filter (empty = all devices).
    pub nodes: Vec<String>,
    /// When `true`, returns only failing findings (`status == "fail"`).
    pub failures_only: bool,
}

impl ManagementPostureQuestion {
    /// Creates a new [`ManagementPostureQuestion`] over all devices.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            failures_only: false,
        }
    }

    /// Executes the question against `snapshot`.
    #[must_use]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    pub fn evaluate(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let mut table = AnswerTable::new(
            "managementPosture",
            vec![
                AnswerColumn::new("node", AnswerColumnType::String),
                AnswerColumn::new("domain", AnswerColumnType::String),
                AnswerColumn::new("check", AnswerColumnType::String),
                AnswerColumn::new("status", AnswerColumnType::String),
                AnswerColumn::new("severity", AnswerColumnType::String),
                AnswerColumn::new("detail", AnswerColumnType::String),
            ],
        );

        let mut push_row = |node: &str,
                            domain: &str,
                            check: &str,
                            passed: bool,
                            severity: &str,
                            detail: String| {
            if self.failures_only && passed {
                return;
            }
            let status = if passed { "pass" } else { "fail" };
            table.push_row(
                AnswerRow::new()
                    .with_value("node", node)
                    .with_value("domain", domain)
                    .with_value("check", check)
                    .with_value("status", status)
                    .with_value("severity", severity)
                    .with_value("detail", detail),
            );
        };

        for (node, dev) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            let mgmt = dev.model.effective_management();

            let weak_ssh_ver = mgmt
                .access
                .ssh
                .as_ref()
                .and_then(|s| s.version)
                .is_some_and(|v| v < 2);
            let telnet_allowed = mgmt.access.vty_lines.iter().any(|vty| {
                vty.transport_input
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case("telnet") || t.eq_ignore_ascii_case("all"))
            });
            if weak_ssh_ver || telnet_allowed {
                push_row(
                    node,
                    "access",
                    "ssh_hardening",
                    false,
                    "high",
                    format!(
                        "weak SSH/VTY access: weak_ssh_version={weak_ssh_ver}, telnet_allowed={telnet_allowed}"
                    ),
                );
            } else if mgmt.access.ssh.is_some() || !mgmt.access.vty_lines.is_empty() {
                push_row(
                    node,
                    "access",
                    "ssh_hardening",
                    true,
                    "info",
                    "SSHv2 enforced and Telnet disallowed".to_string(),
                );
            }

            for vty in &mgmt.access.vty_lines {
                let has_acl = vty.acl_in_v4.is_some() || vty.acl_in_v6.is_some();
                push_row(
                    node,
                    "access",
                    "vty_acl",
                    has_acl,
                    if has_acl { "info" } else { "medium" },
                    if has_acl {
                        format!("line {} protected by ACL", vty.name)
                    } else {
                        format!("line {} has no inbound access-class ACL", vty.name)
                    },
                );
            }

            let http_enabled = mgmt
                .access
                .apis
                .iter()
                .any(|a| a.enabled && a.kind == ManagementApiKind::Http);
            if http_enabled {
                push_row(
                    node,
                    "access",
                    "cleartext_http_api",
                    false,
                    "high",
                    "cleartext HTTP management API is enabled".to_string(),
                );
            }

            let snmp = &mgmt.observability.snmp;
            if !snmp.communities.is_empty() {
                let has_rw = snmp
                    .communities
                    .iter()
                    .any(|c| c.access_mode.eq_ignore_ascii_case("rw"));
                push_row(
                    node,
                    "observability",
                    "snmp_v2c_cleartext",
                    false,
                    if has_rw { "high" } else { "medium" },
                    format!(
                        "{} SNMPv1/v2c community string(s) configured (rw={has_rw})",
                        snmp.communities.len()
                    ),
                );
            }
            if !snmp.v3_groups.is_empty() {
                let weak_group = snmp
                    .v3_groups
                    .iter()
                    .find(|g| g.security_level != SnmpV3SecurityLevel::AuthPriv);
                if let Some(g) = weak_group {
                    push_row(
                        node,
                        "observability",
                        "snmp_v3_auth_priv",
                        false,
                        "medium",
                        format!(
                            "SNMPv3 group '{}' uses weak security level '{}'",
                            g.name,
                            g.security_level.as_str()
                        ),
                    );
                } else {
                    push_row(
                        node,
                        "observability",
                        "snmp_v3_auth_priv",
                        true,
                        "info",
                        format!(
                            "all {} SNMPv3 group(s) enforce authPriv",
                            snmp.v3_groups.len()
                        ),
                    );
                }
            }

            let has_ntp = !mgmt.time_and_naming.ntp_servers.is_empty();
            push_row(
                node,
                "time_and_naming",
                "ntp_configured",
                has_ntp,
                if has_ntp { "info" } else { "medium" },
                format!(
                    "{} NTP server(s) configured",
                    mgmt.time_and_naming.ntp_servers.len()
                ),
            );

            let has_syslog = !mgmt.observability.syslog_hosts.is_empty();
            push_row(
                node,
                "observability",
                "syslog_configured",
                has_syslog,
                if has_syslog { "info" } else { "medium" },
                format!(
                    "{} remote syslog host(s) configured",
                    mgmt.observability.syslog_hosts.len()
                ),
            );

            let has_aaa = !mgmt.aaa.server_groups.is_empty() || !mgmt.aaa.login_lists.is_empty();
            push_row(
                node,
                "aaa",
                "aaa_configured",
                has_aaa,
                if has_aaa { "info" } else { "medium" },
                format!(
                    "{} AAA server group(s), {} login list(s)",
                    mgmt.aaa.server_groups.len(),
                    mgmt.aaa.login_lists.len()
                ),
            );

            let has_copp = mgmt.copp.service_policy_in.is_some()
                || mgmt.copp.host_protect_acl_v4.is_some()
                || mgmt.copp.host_protect_acl_v6.is_some();
            if has_copp {
                push_row(
                    node,
                    "copp",
                    "copp_configured",
                    true,
                    "info",
                    "control-plane policing or host-protect ACL configured".to_string(),
                );
            }
        }

        table
    }
}

/// Inventories programmatic APIs (`gNMI`, `NETCONF`, `RESTCONF`, `HTTPS`),
/// flow exporters (`NetFlow v9`, `IPFIX`, `sFlow`), streaming telemetry
/// subscriptions, and Ring 2 telemetry agents (`TerminAttr`, etc.).
#[derive(Debug, Clone, Default)]
pub struct TelemetryAndFlowQuestion {
    /// Optional device-name filter (empty = all devices).
    pub nodes: Vec<String>,
}

impl TelemetryAndFlowQuestion {
    /// Creates a new [`TelemetryAndFlowQuestion`] over all devices.
    #[must_use]
    pub const fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    /// Executes the question against `snapshot`.
    #[must_use]
    pub fn evaluate(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let mut table = AnswerTable::new(
            "telemetryAndFlow",
            vec![
                AnswerColumn::new("node", AnswerColumnType::String),
                AnswerColumn::new("kind", AnswerColumnType::String),
                AnswerColumn::new("name", AnswerColumnType::String),
                AnswerColumn::new("protocol", AnswerColumnType::String),
                AnswerColumn::new("endpoint", AnswerColumnType::String),
                AnswerColumn::new("vrf", AnswerColumnType::String),
                AnswerColumn::new("enabled", AnswerColumnType::Boolean),
            ],
        );

        for (node, dev) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            let mgmt = dev.model.effective_management();

            for api in &mgmt.access.apis {
                let endpoint = api
                    .port
                    .map_or_else(|| "default".to_string(), |p| format!("port:{p}"));
                table.push_row(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("kind", "api")
                        .with_value("name", api.kind.as_str())
                        .with_value("protocol", api.kind.as_str())
                        .with_value("endpoint", endpoint)
                        .with_value("vrf", api.vrf.as_deref().unwrap_or("default"))
                        .with_value("enabled", api.enabled),
                );
            }

            for exp in &mgmt.observability.flow_exporters {
                let endpoint = match exp.port {
                    Some(p) => format!("{}:{p}", exp.destination),
                    None => exp.destination.clone(),
                };
                table.push_row(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("kind", "flow_exporter")
                        .with_value("name", exp.name.as_str())
                        .with_value("protocol", exp.protocol.as_str())
                        .with_value("endpoint", endpoint)
                        .with_value("vrf", exp.vrf.as_deref().unwrap_or("default"))
                        .with_value("enabled", true),
                );
            }

            for sub in &mgmt.observability.telemetry_subscriptions {
                table.push_row(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("kind", "telemetry_subscription")
                        .with_value("name", sub.name.as_str())
                        .with_value("protocol", sub.encoding.as_deref().unwrap_or("gnmi"))
                        .with_value("endpoint", sub.destination.as_deref().unwrap_or("dial-in"))
                        .with_value("vrf", sub.vrf.as_deref().unwrap_or("default"))
                        .with_value("enabled", true),
                );
            }

            if let Some(ext) = dev.model.vendor_ext.as_deref() {
                for agent in ext.telemetry_agent_postures() {
                    table.push_row(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("kind", "telemetry_agent")
                            .with_value("name", agent.agent_name)
                            .with_value("protocol", ext.platform_name())
                            .with_value("endpoint", agent.endpoints.join(", "))
                            .with_value("vrf", "default")
                            .with_value("enabled", agent.enabled),
                    );
                }
            }
        }

        table
    }
}

/// Inventories Ring 2 [`hier_config_ir::VendorExtension`] entries and their
/// cross-vendor portability disposition across all devices.
#[derive(Debug, Clone, Default)]
pub struct VendorExtensionsQuestion {
    /// Optional device-name filter (empty = all devices).
    pub nodes: Vec<String>,
}

impl VendorExtensionsQuestion {
    /// Creates a new [`VendorExtensionsQuestion`] over all devices.
    #[must_use]
    pub const fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    /// Executes the question against `snapshot`.
    #[must_use]
    pub fn evaluate(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let mut table = AnswerTable::new(
            "vendorExtensions",
            vec![
                AnswerColumn::new("node", AnswerColumnType::String),
                AnswerColumn::new("platform", AnswerColumnType::String),
                AnswerColumn::new("category", AnswerColumnType::String),
                AnswerColumn::new("key", AnswerColumnType::String),
                AnswerColumn::new("value", AnswerColumnType::String),
                AnswerColumn::new("portability", AnswerColumnType::String),
            ],
        );

        for (node, dev) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            if let Some(ext) = dev.model.vendor_ext.as_deref() {
                for row in ext.flatten_entries() {
                    table.push_row(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("platform", row.platform)
                            .with_value("category", row.category)
                            .with_value("key", row.key)
                            .with_value("value", row.value)
                            .with_value("portability", row.portability.as_str()),
                    );
                }
            }
        }

        table
    }
}
