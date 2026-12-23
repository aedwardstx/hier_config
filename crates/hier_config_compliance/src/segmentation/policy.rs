//! Declarative Zone & Conduit policy model (`zones.json`) for PCI DSS v4.0.1 and
//! Purdue / `ISA/IEC 62443` segmentation assurance (roadmap item `2.11`).

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Current [`ZoneConduitPolicy::schema_version`].
pub const ZONE_POLICY_SCHEMA_VERSION: u32 = 1;

/// Default conduit review interval (PCI DSS v4.0.1 Req 1.2.7: at least every six months).
pub const DEFAULT_REVIEW_INTERVAL_DAYS: u32 = 180;

/// Error raised while parsing or validating a [`ZoneConduitPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError(pub String);

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid zone/conduit policy: {}", self.0)
    }
}

impl std::error::Error for PolicyError {}

/// Security classification of a [`Zone`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ZoneKind {
    /// PCI Cardholder Data Environment (stores, processes, or transmits account data).
    #[serde(alias = "cde")]
    PciCde,
    /// Declared PCI `connected-to` / `security-impacting` systems (bastions, AAA, SIEM).
    #[serde(alias = "connected_to", alias = "security_impacting")]
    PciConnected,
    /// Demilitarized zone hosting publicly accessible system components.
    Dmz,
    /// Untrusted networks (Internet, partners, carrier links). Purdue `L5` by default.
    #[serde(alias = "internet")]
    Untrusted,
    /// Wireless networks (PCI DSS Req 1.3.3).
    Wireless,
    /// Enterprise IT (Purdue `L4` by default).
    EnterpriseIt,
    /// Operational-technology zone classified by [`Zone::purdue_level`].
    Purdue,
    /// Any other internal zone (default; out of PCI scope unless contaminated).
    #[default]
    #[serde(alias = "out_of_scope", alias = "oos")]
    Internal,
}

impl ZoneKind {
    /// Stable snake-case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PciCde => "pci_cde",
            Self::PciConnected => "pci_connected",
            Self::Dmz => "dmz",
            Self::Untrusted => "untrusted",
            Self::Wireless => "wireless",
            Self::EnterpriseIt => "enterprise_it",
            Self::Purdue => "purdue",
            Self::Internal => "internal",
        }
    }
}

/// Purdue Enterprise Reference Architecture level (with the `L2.5` `IIoT`, `L3.5` IDMZ,
/// and Safety-Instrumented System conventions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PurdueLevel {
    /// Level 0 — physical process (sensors, actuators, drives).
    #[serde(alias = "l0")]
    L0Process,
    /// Level 1 — basic control (PLCs, RTUs, DCS controllers).
    #[serde(alias = "l1")]
    L1BasicControl,
    /// Safety-Instrumented System enclave (`SIS` / `SL-T 4`).
    #[serde(alias = "sis")]
    SisSafety,
    /// Level 2 — area supervisory control (HMIs, engineering workstations).
    #[serde(alias = "l2")]
    L2AreaHmi,
    /// Level 2.5 — `IIoT` edge telemetry gateways.
    #[serde(rename = "l2_5_iiot", alias = "l2_5", alias = "iiot")]
    L25Iiot,
    /// Level 3 — site operations (historian, MES, plant AD).
    #[serde(alias = "l3")]
    L3SiteOps,
    /// Level 3.5 — Industrial DMZ with mandatory session termination.
    #[serde(rename = "l3_5_idmz", alias = "l3_5", alias = "idmz")]
    L35Idmz,
    /// Level 4 — enterprise IT.
    #[serde(alias = "l4")]
    L4EnterpriseIt,
    /// Level 5 — Internet / cloud / untrusted.
    #[serde(alias = "l5")]
    L5Untrusted,
}

impl PurdueLevel {
    /// Stable snake-case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L0Process => "l0_process",
            Self::L1BasicControl => "l1_basic_control",
            Self::SisSafety => "sis_safety",
            Self::L2AreaHmi => "l2_area_hmi",
            Self::L25Iiot => "l2_5_iiot",
            Self::L3SiteOps => "l3_site_ops",
            Self::L35Idmz => "l3_5_idmz",
            Self::L4EnterpriseIt => "l4_enterprise_it",
            Self::L5Untrusted => "l5_untrusted",
        }
    }

    /// Display label used by swimlane renderers (`L0` .. `L5`, `SIS`, `L2.5`, `L3.5`).
    pub const fn label(self) -> &'static str {
        match self {
            Self::L0Process => "L0",
            Self::L1BasicControl => "L1",
            Self::SisSafety => "SIS",
            Self::L2AreaHmi => "L2",
            Self::L25Iiot => "L2.5",
            Self::L3SiteOps => "L3",
            Self::L35Idmz => "L3.5",
            Self::L4EnterpriseIt => "L4",
            Self::L5Untrusted => "L5",
        }
    }

    /// `true` for IT/Internet levels (`L4`, `L5`).
    pub const fn is_it(self) -> bool {
        matches!(self, Self::L4EnterpriseIt | Self::L5Untrusted)
    }

    /// `true` for OT levels strictly below the IDMZ (`L0`–`L3`, `SIS`, `L2.5`).
    pub const fn is_ot(self) -> bool {
        matches!(
            self,
            Self::L0Process
                | Self::L1BasicControl
                | Self::SisSafety
                | Self::L2AreaHmi
                | Self::L25Iiot
                | Self::L3SiteOps
        )
    }

    /// `true` for cell-scoped levels (`L0`–`L2`, `SIS`) subject to horizontal isolation.
    pub const fn is_cell_level(self) -> bool {
        matches!(
            self,
            Self::L0Process | Self::L1BasicControl | Self::SisSafety | Self::L2AreaHmi
        )
    }
}

/// `ISA/IEC 62443` target security level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SecurityLevel {
    /// `SL1` — protection against casual or coincidental violation.
    #[serde(rename = "SL1", alias = "sl1")]
    Sl1,
    /// `SL2` — intentional violation using simple means.
    #[serde(rename = "SL2", alias = "sl2")]
    Sl2,
    /// `SL3` — sophisticated means with moderate resources.
    #[serde(rename = "SL3", alias = "sl3")]
    Sl3,
    /// `SL4` — sophisticated means with extended resources.
    #[serde(rename = "SL4", alias = "sl4")]
    Sl4,
}

/// A named security zone bound to topology selectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    /// Unique zone identifier.
    pub id: String,
    /// Zone classification.
    #[serde(default)]
    pub kind: ZoneKind,
    /// Purdue level (required for [`ZoneKind::Purdue`]; inferred for `untrusted` /
    /// `enterprise_it`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purdue_level: Option<PurdueLevel>,
    /// Manufacturing cell / substation bay / building zone identifier for horizontal isolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell_id: Option<String>,
    /// `ISA/IEC 62443` target security level (`SL-T`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iec_security_level_target: Option<SecurityLevel>,
    /// When `true`, no routed packet may transit this zone between other zones
    /// (IDMZ mandatory session termination). Defaults to `true` for `L3.5 IDMZ`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub must_terminate_sessions: Option<bool>,
    /// Topology selectors (`prefix=`, `vrf=`, `interface=`, `device=`, `vlan=`,
    /// `fw_zone=`, `description=`, `host=`).
    #[serde(default)]
    pub selectors: Vec<String>,
}

impl Zone {
    /// Creates a zone with `id`, `kind`, and selectors.
    pub fn new(id: impl Into<String>, kind: ZoneKind, selectors: &[&str]) -> Self {
        Self {
            id: id.into(),
            kind,
            purdue_level: None,
            cell_id: None,
            iec_security_level_target: None,
            must_terminate_sessions: None,
            selectors: selectors.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    /// Effective Purdue level (explicit, or inferred from [`ZoneKind`]).
    pub const fn effective_level(&self) -> Option<PurdueLevel> {
        match (self.purdue_level, self.kind) {
            (Some(level), _) => Some(level),
            (None, ZoneKind::Untrusted) => Some(PurdueLevel::L5Untrusted),
            (None, ZoneKind::EnterpriseIt) => Some(PurdueLevel::L4EnterpriseIt),
            _ => None,
        }
    }

    /// `true` for PCI Cardholder Data Environment zones.
    pub fn is_cde(&self) -> bool {
        self.kind == ZoneKind::PciCde
    }

    /// `true` when this zone is the Purdue `L3.5` IDMZ.
    pub fn is_idmz(&self) -> bool {
        self.effective_level() == Some(PurdueLevel::L35Idmz)
    }

    /// `true` when this zone requires mandatory session termination.
    pub fn terminates_sessions(&self) -> bool {
        self.must_terminate_sessions
            .unwrap_or_else(|| self.is_idmz())
    }

    /// `true` when this zone participates in Purdue analysis (explicit OT level).
    pub const fn is_purdue_classified(&self) -> bool {
        self.purdue_level.is_some()
    }
}

/// IANA protocol number for TCP.
pub const PROTO_TCP: u8 = 6;
/// IANA protocol number for UDP.
pub const PROTO_UDP: u8 = 17;
/// IANA protocol number for ICMP.
pub const PROTO_ICMP: u8 = 1;
/// IANA protocol number for `ICMPv6`.
pub const PROTO_ICMPV6: u8 = 58;
/// IANA protocol number for SCTP.
pub const PROTO_SCTP: u8 = 132;

/// Protocol/port service selector parsed from strings like `tcp/443`, `udp/2222`,
/// `tcp/8000-8100`, `icmp`, `icmp/8`, `ip/50`, `esp`, or `any`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Service {
    /// IP protocol number (`None` = any protocol).
    pub protocol: Option<u8>,
    /// Inclusive L4 destination port range (TCP/UDP/SCTP only).
    pub ports: Option<(u16, u16)>,
    /// ICMP / `ICMPv6` type selector.
    pub icmp_type: Option<u8>,
}

impl Service {
    /// Matches all traffic.
    pub const ANY: Self = Self {
        protocol: None,
        ports: None,
        icmp_type: None,
    };

    /// Creates a TCP service for a single destination port.
    pub const fn tcp(port: u16) -> Self {
        Self {
            protocol: Some(PROTO_TCP),
            ports: Some((port, port)),
            icmp_type: None,
        }
    }

    /// `true` when the service matches every protocol and port.
    pub const fn is_any(self) -> bool {
        self.protocol.is_none()
    }

    /// `true` for port-bearing transport protocols.
    pub const fn has_ports(self) -> bool {
        matches!(self.protocol, Some(PROTO_TCP | PROTO_UDP | PROTO_SCTP))
    }

    /// `true` when this service selects every TCP/UDP port (or any protocol).
    pub const fn is_port_wildcard(self) -> bool {
        self.is_any() || (self.has_ports() && self.ports.is_none())
    }

    /// `true` when the service range intersects `port` for protocol `proto`.
    pub fn covers(self, proto: u8, port: u16) -> bool {
        match (self.protocol, self.ports) {
            (None, _) => true,
            (Some(p), None) => p == proto,
            (Some(p), Some((lo, hi))) => p == proto && (lo..=hi).contains(&port),
        }
    }

    fn parse_protocol(name: &str) -> Result<u8, PolicyError> {
        match name {
            "tcp" => Ok(PROTO_TCP),
            "udp" => Ok(PROTO_UDP),
            "icmp" => Ok(PROTO_ICMP),
            "icmpv6" | "ipv6-icmp" => Ok(PROTO_ICMPV6),
            "esp" => Ok(50),
            "ah" => Ok(51),
            "gre" => Ok(47),
            "sctp" => Ok(PROTO_SCTP),
            "ospf" => Ok(89),
            "vrrp" => Ok(112),
            other => other
                .parse::<u8>()
                .map_err(|_| PolicyError(format!("unknown protocol '{other}'"))),
        }
    }

    fn parse_ports(raw: &str) -> Result<(u16, u16), PolicyError> {
        let parse = |s: &str| {
            s.trim()
                .parse::<u16>()
                .map_err(|_| PolicyError(format!("invalid port '{s}'")))
        };
        let (start, end) = if let Some((lo, hi)) = raw.split_once('-') {
            (parse(lo)?, parse(hi)?)
        } else {
            let port = parse(raw)?;
            (port, port)
        };
        if start > end {
            return Err(PolicyError(format!("inverted port range '{raw}'")));
        }
        Ok((start, end))
    }
}

impl FromStr for Service {
    type Err = PolicyError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let lowered = raw.trim().to_ascii_lowercase();
        if matches!(lowered.as_str(), "any" | "ip" | "all" | "*") {
            return Ok(Self::ANY);
        }
        let (proto_raw, arg) = match lowered.split_once('/') {
            Some((p, a)) => (p, Some(a)),
            None => (lowered.as_str(), None),
        };
        let (proto_name, arg) = if proto_raw == "ip" {
            (arg.unwrap_or("any"), None)
        } else {
            (proto_raw, arg)
        };
        if proto_name == "any" {
            return Ok(Self::ANY);
        }
        let protocol = Self::parse_protocol(proto_name)?;
        let mut svc = Self {
            protocol: Some(protocol),
            ports: None,
            icmp_type: None,
        };
        match (arg, protocol) {
            (None, _) => {}
            (Some(a), PROTO_ICMP | PROTO_ICMPV6) => {
                svc.icmp_type = Some(
                    a.parse::<u8>()
                        .map_err(|_| PolicyError(format!("invalid ICMP type in '{raw}'")))?,
                );
            }
            (Some(a), _) if svc.has_ports() => svc.ports = Some(Self::parse_ports(a)?),
            (Some(_), _) => {
                return Err(PolicyError(format!(
                    "service '{raw}' cannot specify ports for a portless protocol"
                )));
            }
        }
        Ok(svc)
    }
}

impl fmt::Display for Service {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.protocol {
            None => return f.write_str("any"),
            Some(PROTO_TCP) => "tcp".to_string(),
            Some(PROTO_UDP) => "udp".to_string(),
            Some(PROTO_SCTP) => "sctp".to_string(),
            Some(PROTO_ICMP) => "icmp".to_string(),
            Some(PROTO_ICMPV6) => "icmpv6".to_string(),
            Some(other) => format!("ip/{other}"),
        };
        match (self.ports, self.icmp_type) {
            (Some((a, b)), _) if a == b => write!(f, "{name}/{a}"),
            (Some((a, b)), _) => write!(f, "{name}/{a}-{b}"),
            (None, Some(t)) => write!(f, "{name}/{t}"),
            (None, None) => f.write_str(&name),
        }
    }
}

/// Conduit classification for Purdue conduit-legality laws.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ConduitKind {
    /// Ordinary data-exchange conduit.
    #[default]
    Standard,
    /// Remote OEM / vendor support access (must be time-bounded and cell-pinned).
    VendorAccess,
}

/// Explicitly permitted inter-zone communication path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "declarative policy attestations map 1:1 to the zones.json schema"
)]
pub struct Conduit {
    /// Unique conduit identifier.
    pub id: String,
    /// Initiating zone.
    pub from_zone: String,
    /// Responding zone.
    pub to_zone: String,
    /// Permitted services (`tcp/443`, `udp/2222`, `icmp`, `any`, ...).
    #[serde(default)]
    pub allowed_services: Vec<String>,
    /// Optional narrowing of initiator source prefixes (should lie inside `from_zone`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_prefixes: Vec<String>,
    /// Optional narrowing of responder destination prefixes (should lie inside `to_zone`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_prefixes: Vec<String>,
    /// Whether every enforcement point must statefully track this conduit (no
    /// stateless return-path permits).
    #[serde(default)]
    pub require_stateful_inspection: bool,
    /// Required transport encryption (e.g. `tls_1_2_plus`, `ipsec`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_encryption: Option<String>,
    /// Documented business justification (PCI DSS Req 1.2.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    /// Accountable owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Date of the last documented review (`YYYY-MM-DD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed: Option<String>,
    /// Review interval in days (defaults to 180 per PCI DSS Req 1.2.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_interval_days: Option<u32>,
    /// Time-bounded approval expiry (`YYYY-MM-DD`); expired conduits become violations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_until: Option<String>,
    /// Administrative state (`false` = conduit withdrawn; traffic must be blocked).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Conduit classification.
    #[serde(default)]
    pub kind: ConduitKind,
    /// Attests an explicit inter-cell interlock (required for cross-`cell_id` conduits).
    #[serde(default)]
    pub cell_interlock: bool,
    /// Attests read-only / telemetry-only function codes (required into `SIS` and for
    /// `L2.5` southbound collection).
    #[serde(default)]
    pub read_only: bool,
}

const fn default_true() -> bool {
    true
}

impl Conduit {
    /// Creates an enabled standard conduit with the given services.
    pub fn new(id: impl Into<String>, from: &str, to: &str, services: &[&str]) -> Self {
        Self {
            id: id.into(),
            from_zone: from.to_string(),
            to_zone: to.to_string(),
            allowed_services: services.iter().map(|s| (*s).to_string()).collect(),
            src_prefixes: Vec::new(),
            dst_prefixes: Vec::new(),
            require_stateful_inspection: false,
            require_encryption: None,
            justification: None,
            owner: None,
            last_reviewed: None,
            review_interval_days: None,
            approved_until: None,
            enabled: true,
            kind: ConduitKind::Standard,
            cell_interlock: false,
            read_only: false,
        }
    }

    /// Parses [`Self::allowed_services`] (empty = no services).
    ///
    /// # Errors
    /// Returns [`PolicyError`] for malformed service strings.
    pub fn services(&self) -> Result<Vec<Service>, PolicyError> {
        self.allowed_services
            .iter()
            .map(|s| s.parse::<Service>())
            .collect()
    }

    /// Effective review interval in days.
    pub fn review_interval(&self) -> u32 {
        self.review_interval_days
            .unwrap_or(DEFAULT_REVIEW_INTERVAL_DAYS)
    }

    /// `true` when the conduit is enabled and not expired on `day`.
    pub fn is_active_on(&self, day: i64) -> bool {
        self.enabled
            && self
                .approved_until
                .as_deref()
                .and_then(|d| parse_date(d).ok())
                .is_none_or(|until| day <= until)
    }
}

/// Default action applied between distinct zones without a declared conduit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterZoneDefault {
    /// Deny by default, allow by exception (PCI DSS 1.3/1.4, `IEC 62443-3-3 SR 5.2 RE 1`).
    #[default]
    Deny,
    /// Only PCI CDE and Purdue-classified zone pairs are proven isolated.
    RegulatedOnly,
}

/// Root declarative zone/conduit policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneConduitPolicy {
    /// Policy schema version (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Declared compliance frameworks (`pci_dss_4_0_1`, `iec_62443_3_3`, `purdue`).
    #[serde(default)]
    pub frameworks: Vec<String>,
    /// Evaluation date (`YYYY-MM-DD`) for review/TTL checks (defaults to today, UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
    /// Default inter-zone action.
    #[serde(default)]
    pub default_inter_zone: InterZoneDefault,
    /// Declared zones.
    #[serde(default)]
    pub zones: Vec<Zone>,
    /// Declared conduits.
    #[serde(default)]
    pub conduits: Vec<Conduit>,
}

const fn default_schema_version() -> u32 {
    ZONE_POLICY_SCHEMA_VERSION
}

impl Default for ZoneConduitPolicy {
    fn default() -> Self {
        Self {
            schema_version: ZONE_POLICY_SCHEMA_VERSION,
            frameworks: Vec::new(),
            as_of: None,
            default_inter_zone: InterZoneDefault::Deny,
            zones: Vec::new(),
            conduits: Vec::new(),
        }
    }
}

impl ZoneConduitPolicy {
    /// Parses and validates a JSON policy document.
    ///
    /// # Errors
    /// Returns [`PolicyError`] on malformed JSON or failed validation.
    pub fn from_json(text: &str) -> Result<Self, PolicyError> {
        let policy: Self =
            serde_json::from_str(text).map_err(|err| PolicyError(err.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Parses and validates a policy from a JSON value.
    ///
    /// # Errors
    /// Returns [`PolicyError`] on malformed input or failed validation.
    pub fn from_value(value: serde_json::Value) -> Result<Self, PolicyError> {
        let policy: Self =
            serde_json::from_value(value).map_err(|err| PolicyError(err.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Returns the zone with `id`.
    pub fn zone(&self, id: &str) -> Option<&Zone> {
        self.zones.iter().find(|z| z.id == id)
    }

    /// Structural validation: schema version, unique ids, known zone references,
    /// parseable services/dates, and Purdue-level presence for `purdue` zones.
    ///
    /// # Errors
    /// Returns the first [`PolicyError`] encountered.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema_version != ZONE_POLICY_SCHEMA_VERSION {
            return Err(PolicyError(format!(
                "unsupported schema_version {} (expected {ZONE_POLICY_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if let Some(as_of) = &self.as_of {
            parse_date(as_of)?;
        }
        let mut zone_ids = BTreeSet::new();
        for zone in &self.zones {
            if zone.id.trim().is_empty() || !zone_ids.insert(zone.id.as_str()) {
                return Err(PolicyError(format!(
                    "duplicate or empty zone id '{}'",
                    zone.id
                )));
            }
            if zone.kind == ZoneKind::Purdue && zone.purdue_level.is_none() {
                return Err(PolicyError(format!(
                    "purdue zone '{}' requires purdue_level",
                    zone.id
                )));
            }
        }
        let mut conduit_ids = BTreeSet::new();
        for conduit in &self.conduits {
            if conduit.id.trim().is_empty() || !conduit_ids.insert(conduit.id.as_str()) {
                return Err(PolicyError(format!(
                    "duplicate or empty conduit id '{}'",
                    conduit.id
                )));
            }
            for zone_ref in [&conduit.from_zone, &conduit.to_zone] {
                if !zone_ids.contains(zone_ref.as_str()) {
                    return Err(PolicyError(format!(
                        "conduit '{}' references unknown zone '{zone_ref}'",
                        conduit.id
                    )));
                }
            }
            conduit.services()?;
            for date in [&conduit.last_reviewed, &conduit.approved_until]
                .into_iter()
                .flatten()
            {
                parse_date(date)?;
            }
        }
        Ok(())
    }

    /// Effective evaluation day (days since the Unix epoch).
    ///
    /// # Errors
    /// Returns [`PolicyError`] for a malformed `as_of` date.
    pub fn evaluation_day(&self, override_as_of: Option<&str>) -> Result<i64, PolicyError> {
        match override_as_of.or(self.as_of.as_deref()) {
            Some(date) => parse_date(date),
            None => Ok(today_epoch_day()),
        }
    }
}

/// Parses `YYYY-MM-DD` into days since `1970-01-01`.
///
/// # Errors
/// Returns [`PolicyError`] for malformed or out-of-range dates.
pub fn parse_date(raw: &str) -> Result<i64, PolicyError> {
    let err = || PolicyError(format!("invalid date '{raw}' (expected YYYY-MM-DD)"));
    let mut parts = raw.trim().splitn(3, '-');
    let year: i64 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(err)?;
    let month: i64 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(err)?;
    let day: i64 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(err)?;
    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return Err(err());
    }
    Ok(days_from_civil(year, month, day))
}

/// Formats days since `1970-01-01` as `YYYY-MM-DD`.
pub fn format_epoch_day(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Current UTC day (days since `1970-01-01`).
pub fn today_epoch_day() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs() / 86_400).unwrap_or(0))
}

const fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

// Howard Hinnant's `days_from_civil` / `civil_from_days` algorithms.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}
