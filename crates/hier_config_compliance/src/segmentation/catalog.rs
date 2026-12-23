//! Stable catalog of segmentation checks.
//!
//! Each [`SegmentationCheck`] has a stable snake-case identifier used in findings,
//! assertions, and the standards traceability matrix
//! (`docs/experimental/verification/pci-purdue-traceability.md`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Finding severity (ordered from least to most severe).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational observation.
    #[default]
    Info,
    /// Low severity.
    Low,
    /// Medium severity.
    Medium,
    /// High severity.
    High,
    /// Critical severity.
    Critical,
}

impl Severity {
    /// Stable lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(format!("unknown severity '{other}'")),
        }
    }
}

macro_rules! segmentation_checks {
    ($( $(#[doc = $doc:literal])+ $var:ident => ($id:literal, $sev:ident, [$($r:literal),* $(,)?]), )+) => {
        /// Stable segmentation check identifiers.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum SegmentationCheck {
            $( $(#[doc = $doc])+ $var, )+
        }

        impl SegmentationCheck {
            /// Every check in catalog order.
            pub const ALL: &'static [Self] = &[$(Self::$var),+];

            /// Stable snake-case identifier.
            pub const fn id(self) -> &'static str {
                match self { $(Self::$var => $id,)+ }
            }

            /// Default severity of findings raised by this check.
            pub const fn default_severity(self) -> Severity {
                match self { $(Self::$var => Severity::$sev,)+ }
            }

            /// Framework requirement references (`PCI DSS 4.0.1 1.3.1`,
            /// `IEC 62443-3-3 SR 5.2`, `PRD-3`, ...).
            pub const fn references(self) -> &'static [&'static str] {
                match self { $(Self::$var => &[$($r),*],)+ }
            }
        }

        impl FromStr for SegmentationCheck {
            type Err = String;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s.trim() {
                    $($id => Ok(Self::$var),)+
                    other => Err(format!("unknown segmentation check '{other}'")),
                }
            }
        }
    };
}

segmentation_checks! {
    /// Unauthorized reachability between two declared zones (generic deny-by-default).
    ZoneIsolation => ("zone_isolation", High, ["IEC 62443-3-3 SR 5.1", "IEC 62443-3-3 SR 5.2", "IEC 62443-3-2 ZCR 3.1"]),
    /// Non-CDE zone can initiate traffic into the CDE outside declared conduits.
    PciInboundContagion => ("pci_inbound_contagion", Critical, ["PCI DSS 4.0.1 1.3.1", "PCI DSS 4.0.1 11.4.5"]),
    /// CDE can initiate traffic toward a non-CDE zone outside declared conduits.
    PciOutboundEgress => ("pci_outbound_egress", High, ["PCI DSS 4.0.1 1.3.2", "PCI DSS 4.0.1 11.4.5"]),
    /// Untrusted network reaches the CDE directly (no DMZ termination).
    PciUntrustedToCde => ("pci_untrusted_to_cde", Critical, ["PCI DSS 4.0.1 1.4.1", "PCI DSS 4.0.1 1.4.2", "PCI DSS 4.0.1 1.4.4"]),
    /// Wireless network reaches the CDE outside declared conduits.
    PciWirelessToCde => ("pci_wireless_to_cde", Critical, ["PCI DSS 4.0.1 1.3.3"]),
    /// IT/Internet (`L4`/`L5`) and OT (`L0`-`L3`) exchange packets without IDMZ termination.
    PurdueLevelSkip => ("purdue_level_skip", Critical, ["PRD-2", "PRD-3", "IEC 62443-3-2 ZCR 3.2"]),
    /// Two distinct manufacturing cells reach each other without a declared interlock.
    PurdueCellBreach => ("purdue_cell_breach", High, ["PRD-4", "IEC 62443-3-3 SR 5.1"]),
    /// A non-SIS zone reaches the Safety-Instrumented System enclave.
    PurdueSisExposure => ("purdue_sis_exposure", Critical, ["PRD-5", "IEC 62443-3-2 ZCR 3.3"]),
    /// IT/Internet initiates sessions into an `L2.5` `IIoT` edge gateway.
    PurdueIiotInbound => ("purdue_iiot_inbound", High, ["PRD-7"]),
    /// Declared conduit is reachable but no enforcement point tracks it statefully.
    ConduitStateless => ("conduit_stateless", High, ["PCI DSS 4.0.1 1.4.2", "IEC 62443-3-3 SR 5.2"]),
    /// Stateless ACL `established`/TCP-flag permit at a zone boundary (spoofable `ACK`).
    StatelessEstablished => ("stateless_established", High, ["PCI DSS 4.0.1 1.4.2", "PCI DSS 4.0.1 1.3.1"]),
    /// Two zones share a Layer-2 broadcast domain (CDE scope contagion / flat OT VLAN).
    SharedL2Domain => ("shared_l2_domain", High, ["PCI DSS 4.0.1 1.3.1", "IEC 62443-3-3 SR 5.1", "PRD-4"]),
    /// Untrusted-facing interface lacks uRPF or anti-spoofing ingress filtering.
    AntiSpoofingMissing => ("anti_spoofing_missing", Medium, ["PCI DSS 4.0.1 1.4.3"]),
    /// Zone-boundary ACL lacks a logged explicit final deny.
    BoundaryDenyLogging => ("boundary_deny_logging", Low, ["PCI DSS 4.0.1 10.2.1", "IEC 62443-3-3 SR 2.8"]),
    /// Conduit lacks justification, owner, or explicit services.
    ConduitJustification => ("conduit_justification", Medium, ["PCI DSS 4.0.1 1.2.5", "IEC 62443-3-2 ZCR 6.1"]),
    /// Conduit review is overdue (default 180 days).
    ConduitReviewOverdue => ("conduit_review_overdue", Medium, ["PCI DSS 4.0.1 1.2.7"]),
    /// Conduit approval TTL expired (or conduit disabled) but its traffic is still permitted.
    ConduitExpired => ("conduit_expired", High, ["PCI DSS 4.0.1 1.2.7", "PRD-8"]),
    /// Conduit permits all protocols/ports or an unbounded destination.
    ConduitOverlyBroad => ("conduit_overly_broad", Medium, ["PCI DSS 4.0.1 1.2.5", "PCI DSS 4.0.1 1.3.2"]),
    /// Conduit touching a CDE or encryption-required zone permits cleartext services.
    ConduitCleartext => ("conduit_cleartext", Medium, ["PCI DSS 4.0.1 4.2.1", "IEC 62443-3-3 SR 4.1"]),
    /// Declared conduit violates a Purdue conduit-legality law.
    PurdueConduitIllegal => ("purdue_conduit_illegal", High, ["PRD-2", "PRD-3", "PRD-4", "PRD-5", "PRD-7", "PRD-8"]),
    /// Host/endpoint attached to two different zones simultaneously.
    DualHomedHost => ("dual_homed_host", High, ["PRD-6", "PCI DSS 4.0.1 1.5.1"]),
    /// Segmentation fails under a single device or link failure (`N-1`).
    FailoverIsolation => ("failover_isolation", Critical, ["PCI DSS 4.0.1 11.4.5", "IEC 62443-3-3 SR 5.2"]),
    /// Zone selectors resolved to no networks or attachments (isolation unprovable).
    ZoneUnattached => ("zone_unattached", Medium, ["PCI DSS 4.0.1 12.5.2", "PRD-1"]),
    /// One network prefix is claimed by multiple zones (ambiguous scope).
    ZoneOverlap => ("zone_overlap", Medium, ["PCI DSS 4.0.1 12.5.2", "IEC 62443-3-2 ZCR 3.1"]),
    /// Routed network not assigned to any zone (scope completeness gap).
    UnzonedNetwork => ("unzoned_network", Info, ["PCI DSS 4.0.1 12.5.2", "PRD-1"]),
    /// Security service (NTP/syslog/AAA/DNS/SNMP) used by an in-scope device sits in an untrusted or unzoned network.
    SecurityServicePlacement => ("security_service_placement", Medium, ["PCI DSS 4.0.1 12.5.2", "PCI DSS 4.0.1 10.6.2"]),
    /// In-scope (CDE / connected-to) device fails management-plane or crypto hardening.
    InScopeHardening => ("in_scope_hardening", Medium, ["PCI DSS 4.0.1 2.2.4", "PCI DSS 4.0.1 2.2.5", "PCI DSS 4.0.1 2.2.7", "PCI DSS 4.0.1 4.2.1"]),
}

impl fmt::Display for SegmentationCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}
