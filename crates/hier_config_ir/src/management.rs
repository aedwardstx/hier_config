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

use crate::secret::SecretValue;

/// Vendor-neutral AAA login authentication method list.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AaaLoginMethodList {
    /// Method list name (e.g. `"default"`, `"CONSOLE"`).
    pub list_name: String,
    /// Ordered authentication methods (e.g. `["group", "tacacs+", "local"]` or `["none"]`).
    #[serde(default)]
    pub methods: Vec<String>,
    /// Optional raw source line text for reporting provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_line: Option<String>,
}

/// Vendor-neutral SNMP community access entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnmpCommunity {
    /// Community string (stored in [`SecretValue`] for safe redaction).
    pub community: SecretValue,
    /// Canonical access mode (`"ro"` or `"rw"`).
    pub access_mode: String,
    /// Optional client ACL name or prefix restriction (`None` = unrestricted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_filter: Option<String>,
}

/// System identity, domain naming, timezone, and login/MOTD banners.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Whether configuration commits synchronize across dual-RE / Virtual Chassis (`commit synchronize`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub commit_synchronize: bool,
}

/// Configured NTP server entry with VRF, source-interface, preference, and key ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
    /// Whether NTP servers were configured inside a hierarchical `ntp` stanza (XR / FastIron).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ntp_block_syntax: bool,
    /// Whether the NTP client daemon is explicitly enabled (`ntp enable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ntp_enabled: bool,
    /// Whether NTP unicast mode is explicitly enabled (`ntp unicast`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ntp_unicast: bool,
    /// Active time-synchronization protocol (`timesync ntp` / `timesync sntp`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timesync_mode: Option<String>,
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

impl_enum_str!(AaaGroupProtocol { TacacsPlus => "tacacs_plus", Radius => "radius", Ldap => "ldap" });

/// Single AAA server host inside an [`AaaServerGroup`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AaaGroupMember {
    /// Server IP address or hostname.
    pub host: String,
    /// Optional TCP/UDP port override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Optional shared secret (redacted via [`SecretValue`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<SecretValue>,
    /// Optional key encoding kind (e.g., `"encrypted-key"`, `"ciphertext"`, `"7"`, `"0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
    /// Optional timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
    /// Optional retransmit count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmit: Option<u32>,
    /// Optional RADIUS time-window settings (e.g., `"plus-or-minus-time-window"`, `"30"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub time_windows: Vec<String>,
    /// Whether RADIUS dynamic authorization (CoA) is enabled for this host.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dyn_authorization: bool,
    /// Optional server priority (e.g., AOS-CX `server <ip> priority <N>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
}

/// Named AAA server group (`aaa group server tacacs+|radius <NAME>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Optional credential syntax kind (e.g., `"password 5"`, `"password 7"`, `"password ciphertext"`).
    /// `None` defaults to `"secret"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_kind: Option<String>,
    /// Numeric user ID (e.g., Junos `system login user <U> uid <N>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Authorized SSH public keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_keys: Vec<String>,
}

/// Consolidated AAA management configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AaaManagementConfig {
    /// Named AAA server groups keyed by group name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub server_groups: BTreeMap<String, AaaServerGroup>,
    /// Login authentication method lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login_lists: Vec<AaaLoginMethodList>,
    /// Enable authentication method lists (`aaa authentication enable ...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enable_lists: Vec<AaaLoginMethodList>,
    /// Authorization method lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_lists: Vec<AaaMethodList>,
    /// Accounting method lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounting_lists: Vec<AaaMethodList>,
    /// Local user accounts keyed by username.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub local_users: BTreeMap<String, LocalUser>,
    /// Global TACACS+ timeout in seconds (`tacacs-server timeout <N>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tacacs_timeout_secs: Option<u32>,
    /// Global TACACS+ deadtime in minutes (`tacacs-server deadtime <N>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tacacs_deadtime_mins: Option<u32>,
    /// Global TACACS+ shared key (`tacacs-server key [0|7] <key>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tacacs_global_key: Option<SecretValue>,
    /// Optional encoding type for `tacacs_global_key` (e.g., `"7"`, `"0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tacacs_global_key_type: Option<String>,
    /// Global RADIUS timeout in seconds (`radius-server timeout <N>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_timeout_secs: Option<u32>,
    /// Global RADIUS deadtime in minutes (`radius-server deadtime <N>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_deadtime_mins: Option<u32>,
    /// Password storage policy (e.g., ProCurve `password non-plaintext-sha256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_policy: Option<String>,
}

/// SSH server daemon configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Allowed SSH hostkey algorithms (`hostkey-algorithm-list`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostkey_algorithms: Vec<String>,
    /// Idle session timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u32>,
    /// SSH authentication retry limit (`ip ssh authentication-retries <N>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_retries: Option<u8>,
    /// Listen scope (e.g., ProCurve `ip ssh listen data|oobm|both`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_mode: Option<String>,
    /// Whether SSH file transfer (SFTP/SCP) is enabled (`ip ssh filetransfer`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub filetransfer: bool,
    /// Per-VRF SSH daemon enable/disable overrides (e.g., EOS `management ssh / vrf <V> / [no] shutdown`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrf_overrides: Vec<(String, bool)>,
}

const fn default_true() -> bool {
    true
}

/// VTY or Console terminal access line configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineAccessConfig {
    /// Line identifier (e.g., `"vty 0 4"`, `"con 0"`).
    pub name: String,
    /// Allowed inbound transport protocols (e.g., `["ssh"]`, `["telnet", "ssh"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transport_input: Vec<String>,
    /// Allowed outbound transport protocols (e.g., `["ssh"]`, `["none"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transport_output: Vec<String>,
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
    /// Whether `logging synchronous` is enabled on this terminal line.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub logging_synchronous: bool,
    /// Serial stopbits setting (`stopbits 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopbits: Option<u8>,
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

impl_enum_str!(ManagementApiKind { Netconf => "netconf", Restconf => "restconf", Gnmi => "gnmi", Http => "http", Https => "https" });

/// Programmatic management API listener (`NETCONF`, `RESTCONF`, `gNMI`, `HTTP`, `HTTPS`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
    /// Telnet daemon listen scope (e.g., ProCurve `telnet-server listen data`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telnet_listen_mode: Option<String>,
    /// Web management listen scope (e.g., ProCurve `web-management listen data`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_listen_mode: Option<String>,
    /// Whether web-management SSL/TLS is enabled (ProCurve `web-management ssl`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web_ssl: bool,
}

/// Remote syslog collector target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

impl_enum_str!(SnmpV3SecurityLevel { NoAuthNoPriv => "no_auth_no_priv", AuthNoPriv => "auth_no_priv", AuthPriv => "auth_priv" });

/// SNMPv3 view definition (`snmp-server view <NAME> <OID> included|excluded`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Whether auth/priv keys are pre-localized (`localizedkey` on NX-OS).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub localized_key: bool,
}

/// SNMP trap / inform destination host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
    /// Named SNMP allowed client prefix lists (`snmp client-list <name> <prefix>`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub client_lists: BTreeMap<String, Vec<String>>,
    /// System contact string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    /// System location string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Whether SNMPv3 is explicitly enabled (`snmpv3 enable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub v3_enabled: bool,
    /// Whether SNMPv1/v2c is disabled in favor of SNMPv3-only (`snmpv3 only` / `snmp-server snmpv3-only`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub v3_only: bool,
    /// Routing VRF for SNMP daemon (`snmp-server vrf <VRF>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Listen scope (e.g., ProCurve `snmp-server listen data`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_mode: Option<String>,
    /// Local SNMP engine ID (`snmp-server engineID local <id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_id: Option<String>,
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

impl_enum_str!(FlowExportProtocol { NetFlowV9 => "netflow_v9", Ipfix => "ipfix", Sflow => "sflow" });

/// Flow exporter configuration (`NetFlow v9`, `IPFIX`, `sFlow`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
    /// Local on-box syslog file rules keyed by filename (e.g., Junos `system syslog file <name> ...`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub syslog_files: BTreeMap<String, Vec<String>>,
    /// Consolidated SNMPv1/v2c/v3 configuration.
    #[serde(default)]
    pub snmp: SnmpConfig,
    /// Flow exporters (`NetFlow v9`, `IPFIX`, `sFlow`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flow_exporters: Vec<FlowExporterConfig>,
    /// Streaming telemetry subscriptions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telemetry_subscriptions: Vec<TelemetrySubscription>,
    /// Named model-driven telemetry sensor groups (`sensor-group <NAME> / sensor-path <PATH>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telemetry_sensor_groups: Vec<TelemetrySensorGroup>,
    /// Named model-driven telemetry destination groups (`destination-group <NAME>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telemetry_destination_groups: Vec<TelemetryDestinationGroup>,
}

/// Named model-driven telemetry sensor group (`telemetry model-driven / sensor-group <NAME>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetrySensorGroup {
    /// Sensor group name.
    pub name: String,
    /// YANG / OpenConfig sensor paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensor_paths: Vec<String>,
}

/// Named model-driven telemetry destination group (`telemetry model-driven / destination-group <NAME>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryDestinationGroup {
    /// Destination group name.
    pub name: String,
    /// Address family (`"ipv4"` or `"ipv6"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_family: Option<String>,
    /// Collector IP address or hostname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Collector TCP/UDP port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Wire encoding (e.g., `"self-describing-gpb"`, `"gpb"`, `"json"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    /// Transport protocol (e.g., `"tcp"`, `"grpc"`, `"udp"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

/// PKI trustpoint or Trust Anchor (TA) profile (`crypto pki trustpoint` / `crypto pki ta-profile`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PkiTrustpoint {
    /// Trustpoint / TA-profile name.
    pub name: String,
    /// Stanza kind (`"trustpoint"`, `"ta-profile"`, `"certificate-chain"`).
    pub kind: String,
    /// Enrollment method (`"selfsigned"`, `"pkcs12"`, `"terminal"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment: Option<String>,
    /// X.509 subject-name (`subject-name cn=...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_name: Option<String>,
    /// Revocation check method (`"crl"`, `"none"`, `"ocsp"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_check: Option<String>,
    /// Associated RSA keypair label (`rsakeypair <NAME>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsakeypair: Option<String>,
    /// OCSP enforcement level (e.g., AOS-CX `ocsp enforcement-level optional`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocsp_enforcement: Option<String>,
    /// OCSP VRF (e.g., AOS-CX `ocsp vrf default`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocsp_vrf: Option<String>,
    /// Public CA / TA certificate lines (never private keys).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificate_lines: Vec<String>,
}

/// TLS / SSL profile (`management security / ssl profile <NAME>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSslProfile {
    /// Profile name.
    pub name: String,
    /// Allowed TLS protocol versions (e.g., `["1.2"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_versions: Vec<String>,
    /// OpenSSL / vendor cipher-list string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher_list: Option<String>,
    /// Certificate filename (`certificate <cert> key <key>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// Private key filename (`certificate <cert> key <key>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
}

/// PKI trust stores, CA certificates, and TLS/SSL profiles (`Option<Box<PkiConfig>>` on [`ManagementConfig`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PkiConfig {
    /// Configured PKI trustpoints / TA profiles / certificate chains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trustpoints: Vec<PkiTrustpoint>,
    /// Configured TLS / SSL profiles (`management security / ssl profile`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssl_profiles: Vec<TlsSslProfile>,
    /// PKI application bindings (e.g., AOS-CX `crypto pki application https-server ta-profile ...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applications: Vec<String>,
}

/// Control-Plane Policing (`CoPP`) and host-bound traffic protection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
    /// PKI trust stores, CA certificates, and TLS/SSL profiles (boxed to keep `ManagementConfig` compact).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pki: Option<Box<PkiConfig>>,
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
            localized_key: false,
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
