#![allow(clippy::doc_markdown)]
//! Ring 1b vendor-neutral Management-Plane IR (`ManagementConfig`).
//!
//! Covers portable management-plane services across all 14 built-in `Platform` variants:
//! - System identity (`domain_name`, `domain_search`, `timezone`, `login_banner`, `motd_banner`)
//! - Time & naming (`NTP` servers/keys, `DNS` servers with VRF & source-interface)
//! - `AAA` (`TACACS+`/`RADIUS`/`LDAP` server groups, login/authz/acct method lists, `local_users`)
//! - Access services (`SSH`, `VTY`, `console`, `NETCONF`/`RESTCONF`/`gNMI`/`HTTP`/`HTTPS` APIs)
//! - Observability (`syslog`, `SNMPv2c`/`SNMPv3` USM, `NetFlow`/`IPFIX`/`sFlow`, streaming telemetry)
//! - Control-Plane Policing (`CoPP` service policies & host-protect ACLs)
//!
//! Stored behind `Option<Arc<ManagementConfig>>` on [`crate::NeutralConfig`] so identical
//! site management templates deduplicate across devices and non-management devices pay only 8 bytes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::schema::{AaaLoginMethodList, SnmpCommunity};
use crate::secret::SecretValue;

/// System identity, domain naming, timezone, and login/MOTD banners.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SystemIdentityConfig {
    /// Primary DNS domain name (`ip domain-name` / `set system domain-name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    /// Ordered DNS domain search suffixes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_search: Vec<String>,
    /// System timezone identifier (e.g., `"UTC"`, `"EST -5"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Login banner text (shown prior to authentication).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_banner: Option<String>,
    /// Message-of-the-day (MOTD) banner text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motd_banner: Option<String>,
}

/// Configured NTP server entry with VRF, source-interface, preference, and key ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NtpServerEntry {
    /// IP address or hostname of the NTP server.
    pub address: String,
    /// Routing VRF used to reach this NTP server (`None` = default VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Source interface name (`ntp source <iface>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_iface: Option<String>,
    /// Whether this server is marked `prefer`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prefer: bool,
    /// Optional NTP authentication key ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<u32>,
}

/// Configured DNS resolver entry with optional VRF and source-interface.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DnsServerEntry {
    /// IP address or hostname of the DNS resolver.
    pub address: String,
    /// Routing VRF used for DNS queries (`None` = default VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Source interface name for DNS queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_iface: Option<String>,
}

/// Time (`NTP`) and name-resolution (`DNS`) management configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TimeAndNamingConfig {
    /// Configured NTP servers in priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ntp_servers: Vec<NtpServerEntry>,
    /// NTP authentication keys keyed by numeric key ID (redacted via [`SecretValue`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ntp_keys: BTreeMap<u32, SecretValue>,
    /// Global NTP source interface override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntp_source_iface: Option<String>,
    /// Configured DNS servers in priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<DnsServerEntry>,
}

/// AAA transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AaaGroupProtocol {
    /// TACACS+ (RFC 8907).
    TacacsPlus,
    /// RADIUS (RFC 2865).
    Radius,
    /// LDAP / Active Directory.
    Ldap,
}

impl AaaGroupProtocol {
    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TacacsPlus => "tacacs_plus",
            Self::Radius => "radius",
            Self::Ldap => "ldap",
        }
    }
}

/// Single AAA server host inside an [`AaaServerGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AaaGroupMember {
    /// Server IP address or hostname.
    pub host: String,
    /// Optional TCP/UDP port override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Optional shared secret (redacted via [`SecretValue`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<SecretValue>,
    /// Optional timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
}

/// Named AAA server group (`aaa group server tacacs+|radius <NAME>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AaaServerGroup {
    /// Group name (e.g., `"TAC_SERVERS"`, `"tacacs+"`).
    pub name: String,
    /// Protocol (`TacacsPlus`, `Radius`, `Ldap`).
    pub protocol: AaaGroupProtocol,
    /// Optional VRF used to reach group members.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Optional source interface used to reach group members.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_iface: Option<String>,
    /// Ordered server members.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<AaaGroupMember>,
}

/// Generic AAA authorization or accounting method list.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AaaMethodList {
    /// Method list scope/kind (e.g., `"exec"`, `"commands 15"`, `"system"`).
    pub scope: String,
    /// List name (`"default"` or named list).
    pub name: String,
    /// Ordered fallback methods (e.g., `["group TAC_SERVERS", "local"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
}

/// Local break-glass or administrative user account.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LocalUser {
    /// Username.
    pub username: String,
    /// Role / class name (e.g., `"network-admin"`, `"super-user"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Numeric privilege level (e.g., `15` on Cisco/EOS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privilege: Option<u8>,
    /// Password / secret hash (always wrapped in [`SecretValue`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretValue>,
    /// Authorized SSH public keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_keys: Vec<String>,
}

/// Consolidated AAA management configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AaaManagementConfig {
    /// Named AAA server groups keyed by group name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub server_groups: BTreeMap<String, AaaServerGroup>,
    /// Login authentication method lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login_lists: Vec<AaaLoginMethodList>,
    /// Authorization method lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_lists: Vec<AaaMethodList>,
    /// Accounting method lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounting_lists: Vec<AaaMethodList>,
    /// Local user accounts keyed by username.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub local_users: BTreeMap<String, LocalUser>,
}

/// SSH server daemon configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SshServiceConfig {
    /// Whether SSH is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Protocol version (`2` recommended; `1` flagged as weak by `ManagementPostureQuestion`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
    /// Routing VRF for SSH daemon (`None` = default VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Source interface for outbound/inbound SSH.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_iface: Option<String>,
    /// Bound IPv4 access-control list name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_ipv4: Option<String>,
    /// Bound IPv6 access-control list name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_ipv6: Option<String>,
    /// Allowed SSH ciphers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ciphers: Vec<String>,
    /// Allowed SSH MAC algorithms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macs: Vec<String>,
    /// Allowed SSH key-exchange algorithms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kex: Vec<String>,
    /// Idle session timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u32>,
}

const fn default_true() -> bool {
    true
}

/// VTY or Console terminal access line configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LineAccessConfig {
    /// Line identifier (e.g., `"vty 0 4"`, `"con 0"`).
    pub name: String,
    /// Allowed inbound transport protocols (e.g., `["ssh"]`, `["telnet", "ssh"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transport_input: Vec<String>,
    /// Inbound IPv4 ACL (`access-class <ACL> in`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_in_v4: Option<String>,
    /// Inbound IPv6 ACL (`ipv6 access-class <ACL> in`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_in_v6: Option<String>,
    /// VRF qualifier for `access-class ... vrf-also`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Login authentication method list name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_authentication: Option<String>,
    /// Exec idle timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_timeout_secs: Option<u32>,
}

/// Programmatic management API protocol kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementApiKind {
    /// NETCONF over SSH/TLS (RFC 6241).
    Netconf,
    /// RESTCONF over HTTPS (RFC 8040).
    Restconf,
    /// gNMI / gRPC streaming management API.
    Gnmi,
    /// Cleartext HTTP API (eAPI / NX-API HTTP).
    Http,
    /// TLS-encrypted HTTPS API (eAPI / NX-API HTTPS).
    Https,
}

impl ManagementApiKind {
    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Netconf => "netconf",
            Self::Restconf => "restconf",
            Self::Gnmi => "gnmi",
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// Programmatic management API listener (`NETCONF`, `RESTCONF`, `gNMI`, `HTTP`, `HTTPS`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ManagementApiConfig {
    /// API protocol kind.
    pub kind: ManagementApiKind,
    /// Whether this listener is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Listening TCP port (`None` = protocol default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Routing VRF (`None` = default VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// TLS / SSL profile name (when encrypted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_profile: Option<String>,
    /// Bound ACL name restricting API clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<String>,
}

/// Administrative access services (`SSH`, `VTY`, `console`, programmatic APIs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AccessServicesConfig {
    /// SSH server configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshServiceConfig>,
    /// VTY line configurations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vty_lines: Vec<LineAccessConfig>,
    /// Console line configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<LineAccessConfig>,
    /// Programmatic management APIs (`gNMI`, `NETCONF`, `RESTCONF`, `HTTP`/`HTTPS`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apis: Vec<ManagementApiConfig>,
}

/// Remote syslog collector target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SyslogTarget {
    /// Syslog collector IP address or hostname.
    pub host: String,
    /// Routing VRF (`None` = default VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Transport (`"udp"`, `"tcp"`, `"tls"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    /// Destination port (`None` = default `514`/`6514`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Syslog facility (e.g., `"local7"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facility: Option<String>,
    /// Minimum severity level (e.g., `"informational"`, `"warnings"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<String>,
    /// Source interface name (`logging source-interface <iface>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_iface: Option<String>,
}

/// SNMPv3 security level (RFC 3414 USM).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnmpV3SecurityLevel {
    /// No authentication, no privacy (`noauth`).
    NoAuthNoPriv,
    /// Authentication only (`auth`).
    AuthNoPriv,
    /// Authentication and encryption (`priv`).
    AuthPriv,
}

impl SnmpV3SecurityLevel {
    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoAuthNoPriv => "no_auth_no_priv",
            Self::AuthNoPriv => "auth_no_priv",
            Self::AuthPriv => "auth_priv",
        }
    }
}

/// SNMPv3 view definition (`snmp-server view <NAME> <OID> included|excluded`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnmpV3View {
    /// View name.
    pub name: String,
    /// OID subtree (e.g., `"iso"`, `"1.3.6.1"`).
    pub oid_subtree: String,
    /// `true` = included, `false` = excluded.
    #[serde(default = "default_true")]
    pub included: bool,
}

/// SNMPv3 group definition (`snmp-server group <NAME> v3 priv read <V> access <ACL>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnmpV3Group {
    /// Group name.
    pub name: String,
    /// Minimum security level (`noauth`, `auth`, `priv`).
    pub security_level: SnmpV3SecurityLevel,
    /// Read view name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_view: Option<String>,
    /// Write view name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_view: Option<String>,
    /// Optional ACL name restricting SNMPv3 managers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<String>,
}

/// SNMPv3 USM user (`snmp-server user <USER> <GROUP> v3 auth sha <KEY> priv aes 128 <KEY>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnmpV3User {
    /// Username.
    pub username: String,
    /// Group name.
    pub group: String,
    /// Authentication protocol (e.g., `"sha"`, `"sha256"`, `"md5"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_protocol: Option<String>,
    /// Authentication passphrase / localized key (wrapped in [`SecretValue`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_secret: Option<SecretValue>,
    /// Privacy encryption protocol (e.g., `"aes128"`, `"aes256"`, `"des"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priv_protocol: Option<String>,
    /// Privacy passphrase / localized key (wrapped in [`SecretValue`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priv_secret: Option<SecretValue>,
    /// Optional ACL name restricting this user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<String>,
}

/// SNMP trap / inform destination host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnmpTrapHost {
    /// Collector IP address or hostname.
    pub host: String,
    /// SNMP version (`"1"`, `"2c"`, `"3"`).
    pub version: String,
    /// VRF name (`None` = default VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Community or USM username (wrapped in [`SecretValue`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<SecretValue>,
}

/// Consolidated SNMPv1/v2c/v3 configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnmpConfig {
    /// SNMPv1/v2c communities.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub communities: Vec<SnmpCommunity>,
    /// SNMPv3 views.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub v3_views: Vec<SnmpV3View>,
    /// SNMPv3 groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub v3_groups: Vec<SnmpV3Group>,
    /// SNMPv3 USM users.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub v3_users: Vec<SnmpV3User>,
    /// SNMP trap / inform hosts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trap_hosts: Vec<SnmpTrapHost>,
    /// Global SNMP trap/response source interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_iface: Option<String>,
    /// System contact string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    /// System location string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// Flow export protocol kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowExportProtocol {
    /// NetFlow v9 (RFC 3954).
    NetFlowV9,
    /// IPFIX (RFC 7011).
    Ipfix,
    /// sFlow v5.
    Sflow,
}

impl FlowExportProtocol {
    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetFlowV9 => "netflow_v9",
            Self::Ipfix => "ipfix",
            Self::Sflow => "sflow",
        }
    }
}

/// Flow exporter configuration (`NetFlow v9`, `IPFIX`, `sFlow`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowExporterConfig {
    /// Exporter name.
    pub name: String,
    /// Protocol (`NetFlowV9`, `Ipfix`, `Sflow`).
    pub protocol: FlowExportProtocol,
    /// Collector IP address or hostname.
    pub destination: String,
    /// Collector UDP port (`None` = protocol default `2055`/`4739`/`6343`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Routing VRF (`None` = default VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Source interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_iface: Option<String>,
    /// Sampling rate (`1 in N` packets, if configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling_rate: Option<u32>,
}

/// Model-driven streaming telemetry subscription (`gNMI` / `gRPC` dial-out).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TelemetrySubscription {
    /// Subscription name.
    pub name: String,
    /// Sensor paths (OpenConfig / native YANG paths).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensor_paths: Vec<String>,
    /// Collector destination (`host:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// Routing VRF (`None` = default VRF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Sample interval in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_interval_ms: Option<u64>,
    /// Encoding (e.g., `"gpbkv"`, `"json"`, `"proto"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
}

/// Observability configuration (`syslog`, `SNMP`, `NetFlow`/`sFlow`, streaming telemetry).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObservabilityConfig {
    /// Remote syslog targets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub syslog_hosts: Vec<SyslogTarget>,
    /// Local buffered syslog size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_buffer_bytes: Option<u32>,
    /// Global syslog source interface override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_source_iface: Option<String>,
    /// Consolidated SNMPv1/v2c/v3 configuration.
    #[serde(default)]
    pub snmp: SnmpConfig,
    /// Flow exporters (`NetFlow v9`, `IPFIX`, `sFlow`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flow_exporters: Vec<FlowExporterConfig>,
    /// Streaming telemetry subscriptions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telemetry_subscriptions: Vec<TelemetrySubscription>,
}

/// Control-Plane Policing (`CoPP`) and host-bound traffic protection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ControlPlanePolicingConfig {
    /// Ingress `CoPP` service-policy name (`control-plane -> service-policy input <NAME>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_policy_in: Option<String>,
    /// Egress `CoPP` service-policy name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_policy_out: Option<String>,
    /// Host-bound IPv4 protect-RE / control-plane ACL name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_protect_acl_v4: Option<String>,
    /// Host-bound IPv6 protect-RE / control-plane ACL name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_protect_acl_v6: Option<String>,
}

/// Unified Ring 1b vendor-neutral Management-Plane configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ManagementConfig {
    /// System identity, domain, timezone, and banners.
    #[serde(default)]
    pub identity: SystemIdentityConfig,
    /// Time (`NTP`) and name resolution (`DNS`).
    #[serde(default)]
    pub time_and_naming: TimeAndNamingConfig,
    /// AAA server groups, method lists, and local users.
    #[serde(default)]
    pub aaa: AaaManagementConfig,
    /// Administrative access services (`SSH`, `VTY`, `console`, programmatic APIs).
    #[serde(default)]
    pub access: AccessServicesConfig,
    /// Observability (`syslog`, `SNMP`, `NetFlow`/`sFlow`, streaming telemetry).
    #[serde(default)]
    pub observability: ObservabilityConfig,
    /// Control-Plane Policing (`CoPP`) & host-protect ACLs.
    #[serde(default)]
    pub copp: ControlPlanePolicingConfig,
}

impl ManagementConfig {
    /// Returns `true` when no management fields are populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_config_json_roundtrip_and_secret_redaction() {
        let mut mgmt = ManagementConfig::default();
        mgmt.identity.domain_name = Some("corp.example.com".to_string());
        mgmt.identity.timezone = Some("UTC".to_string());
        mgmt.identity.login_banner = Some("Authorized access only".to_string());
        mgmt.time_and_naming.ntp_servers.push(NtpServerEntry {
            address: "192.0.2.10".to_string(),
            vrf: Some("MGMT".to_string()),
            source_iface: Some("Loopback0".to_string()),
            prefer: true,
            key_id: Some(1),
        });
        mgmt.time_and_naming
            .ntp_keys
            .insert(1, SecretValue::new("super-secret-ntp-key"));
        mgmt.observability.snmp.v3_users.push(SnmpV3User {
            username: "netops".to_string(),
            group: "NETOPS_RO".to_string(),
            auth_protocol: Some("sha256".to_string()),
            auth_secret: Some(SecretValue::new("auth-pass-123")),
            priv_protocol: Some("aes128".to_string()),
            priv_secret: Some(SecretValue::new("priv-pass-456")),
            acl: Some("SNMP_IN".to_string()),
        });

        let dbg = format!("{mgmt:?}");
        assert!(!dbg.contains("super-secret-ntp-key"));
        assert!(!dbg.contains("auth-pass-123"));
        assert!(!dbg.contains("priv-pass-456"));

        let redacted_json = serde_json::to_string(&mgmt).expect("redacted serialize");
        assert!(!redacted_json.contains("super-secret-ntp-key"));
        assert!(!redacted_json.contains("auth-pass-123"));
        assert!(!redacted_json.contains("priv-pass-456"));

        let json = crate::secret::serialize_with_secrets(true, || serde_json::to_string(&mgmt))
            .expect("serialize with secrets");
        let back: ManagementConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(mgmt, back);
    }
}
