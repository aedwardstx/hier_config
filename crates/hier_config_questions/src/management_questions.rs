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
use hier_config_questions_core::{answer_columns, answer_row};
use hier_config_topology::NetworkSnapshot;

use crate::answer::AnswerTable;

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
            answer_columns! {
                "node": Str, "domain": Str, "check": Str, "status": Str,
                "severity": Str, "detail": Str,
            },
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
            table.push_row(answer_row! {
                "node" => node, "domain" => domain, "check" => check,
                "status" => status, "severity" => severity, "detail" => detail,
            });
        };

        for (node, dev) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let mgmt = dev.neutral.effective_management();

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
                let detail = if has_acl {
                    format!("line {} protected by ACL", vty.name)
                } else {
                    format!("line {} has no inbound access-class ACL", vty.name)
                };
                push_row(
                    node,
                    "access",
                    "vty_acl",
                    has_acl,
                    if has_acl { "info" } else { "medium" },
                    detail,
                );
            }

            if mgmt
                .access
                .apis
                .iter()
                .any(|a| a.enabled && a.kind == ManagementApiKind::Http)
            {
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
                if let Some(g) = snmp
                    .v3_groups
                    .iter()
                    .find(|g| g.security_level != SnmpV3SecurityLevel::AuthPriv)
                {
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

            for (domain, check, ok, detail) in [
                (
                    "time_and_naming",
                    "ntp_configured",
                    !mgmt.time_and_naming.ntp_servers.is_empty(),
                    format!(
                        "{} NTP server(s) configured",
                        mgmt.time_and_naming.ntp_servers.len()
                    ),
                ),
                (
                    "observability",
                    "syslog_configured",
                    !mgmt.observability.syslog_hosts.is_empty(),
                    format!(
                        "{} remote syslog host(s) configured",
                        mgmt.observability.syslog_hosts.len()
                    ),
                ),
                (
                    "aaa",
                    "aaa_configured",
                    !mgmt.aaa.server_groups.is_empty() || !mgmt.aaa.login_lists.is_empty(),
                    format!(
                        "{} AAA server group(s), {} login list(s)",
                        mgmt.aaa.server_groups.len(),
                        mgmt.aaa.login_lists.len()
                    ),
                ),
            ] {
                push_row(
                    node,
                    domain,
                    check,
                    ok,
                    if ok { "info" } else { "medium" },
                    detail,
                );
            }

            if mgmt.copp.service_policy_in.is_some()
                || mgmt.copp.host_protect_acl_v4.is_some()
                || mgmt.copp.host_protect_acl_v6.is_some()
            {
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
            answer_columns! {
                "node": Str, "kind": Str, "name": Str, "protocol": Str,
                "endpoint": Str, "vrf": Str, "enabled": Bool,
            },
        );

        for (node, dev) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let mgmt = dev.neutral.effective_management();

            for api in &mgmt.access.apis {
                let endpoint = api
                    .port
                    .map_or_else(|| "default".to_string(), |p| format!("port:{p}"));
                table.push_row(answer_row! {
                    "node" => node.as_str(), "kind" => "api",
                    "name" => api.kind.as_str(), "protocol" => api.kind.as_str(),
                    "endpoint" => endpoint,
                    "vrf" => api.vrf.as_deref().unwrap_or("default"),
                    "enabled" => api.enabled,
                });
            }

            for exp in &mgmt.observability.flow_exporters {
                let endpoint = match exp.port {
                    Some(p) => format!("{}:{p}", exp.destination),
                    None => exp.destination.clone(),
                };
                table.push_row(answer_row! {
                    "node" => node.as_str(), "kind" => "flow_exporter",
                    "name" => exp.name.as_str(),
                    "protocol" => exp.protocol.as_str(), "endpoint" => endpoint,
                    "vrf" => exp.vrf.as_deref().unwrap_or("default"),
                    "enabled" => true,
                });
            }

            for sub in &mgmt.observability.telemetry_subscriptions {
                table.push_row(answer_row! {
                    "node" => node.as_str(), "kind" => "telemetry_subscription",
                    "name" => sub.name.as_str(),
                    "protocol" => sub.encoding.as_deref().unwrap_or("gnmi"),
                    "endpoint" => sub.destination.as_deref().unwrap_or("dial-in"),
                    "vrf" => sub.vrf.as_deref().unwrap_or("default"),
                    "enabled" => true,
                });
            }

            if let Some(ext) = dev.vendor_ext.as_deref() {
                for agent in ext.telemetry_agent_postures() {
                    table.push_row(answer_row! {
                        "node" => node.as_str(), "kind" => "telemetry_agent",
                        "name" => agent.agent_name,
                        "protocol" => ext.platform_name(),
                        "endpoint" => agent.endpoints.join(", "),
                        "vrf" => "default", "enabled" => agent.enabled,
                    });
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
            answer_columns! {
                "node": Str, "platform": Str, "category": Str, "key": Str,
                "value": Str, "portability": Str,
            },
        );

        for (node, dev) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            if let Some(ext) = dev.vendor_ext.as_deref() {
                for row in ext.flatten_entries() {
                    table.push_row(answer_row! {
                        "node" => node.as_str(), "platform" => row.platform,
                        "category" => row.category, "key" => row.key,
                        "value" => row.value,
                        "portability" => row.portability.as_str(),
                    });
                }
            }
        }

        table
    }
}
