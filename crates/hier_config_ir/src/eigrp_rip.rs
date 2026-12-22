//! Vendor-neutral EIGRP (RFC 7868) and RIP (RFC 2453) routing protocol models.
//!
//! Models EIGRP processes ([`EigrpProcess`]), K-value metric weights
//! ([`EigrpKValues`]), EIGRP network statements ([`EigrpNetwork`]), per-interface
//! EIGRP/link metrics ([`EigrpInterfaceConfig`]), and RIPv1/v2 processes
//! ([`RipProcess`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::primitives::Ipv4Prefix;
use crate::schema::DEFAULT_VRF;

/// Default administrative distance for internal EIGRP routes (Cisco/Batfish standard).
pub const DEFAULT_EIGRP_INTERNAL_AD: u8 = 90;

/// Default administrative distance for external EIGRP routes (Cisco/Batfish standard).
pub const DEFAULT_EIGRP_EXTERNAL_AD: u8 = 170;

/// Default administrative distance for RIP routes (Cisco/Batfish standard).
pub const DEFAULT_RIP_ADMIN_DISTANCE: u8 = 120;

/// Default RIP protocol version (`RIPv2`, RFC 2453).
pub const DEFAULT_RIP_VERSION: u8 = 2;

/// Default interface bandwidth in kilobits per second (1 Gbps) when unconfigured.
pub const DEFAULT_EIGRP_BANDWIDTH_KBPS: u32 = 1_000_000;

/// Default interface delay in tens of microseconds (100 usec) when unconfigured.
pub const DEFAULT_EIGRP_DELAY_TENS_USEC: u32 = 10;

fn default_vrf_name() -> String {
    DEFAULT_VRF.to_string()
}

const fn default_eigrp_internal_ad() -> u8 {
    DEFAULT_EIGRP_INTERNAL_AD
}

const fn default_eigrp_external_ad() -> u8 {
    DEFAULT_EIGRP_EXTERNAL_AD
}

const fn default_rip_version() -> u8 {
    DEFAULT_RIP_VERSION
}

const fn default_rip_admin_distance() -> u8 {
    DEFAULT_RIP_ADMIN_DISTANCE
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

/// EIGRP composite metric weight coefficients (`metric weights 0 k1 k2 k3 k4 k5 [k6]`).
///
/// Defaults to Cisco/RFC 7868 standard weights (`k1 = 1, k2 = 0, k3 = 1, k4 = 0, k5 = 0, k6 = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EigrpKValues {
    /// Bandwidth weight (default `1`).
    pub k1: u8,
    /// Load weight (default `0`).
    pub k2: u8,
    /// Delay weight (default `1`).
    pub k3: u8,
    /// Reliability weight (default `0`).
    pub k4: u8,
    /// MTU / reliability divisor weight (default `0`).
    pub k5: u8,
    /// Extended attribute (jitter/energy) weight for RFC 7868 wide metrics (default `0`).
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub k6: u8,
}

impl Default for EigrpKValues {
    fn default() -> Self {
        Self {
            k1: 1,
            k2: 0,
            k3: 1,
            k4: 0,
            k5: 0,
            k6: 0,
        }
    }
}

impl EigrpKValues {
    /// Creates an [`EigrpKValues`] with explicit `k1..=k5` coefficients (`k6 = 0`).
    #[must_use]
    pub const fn new(k1: u8, k2: u8, k3: u8, k4: u8, k5: u8) -> Self {
        Self {
            k1,
            k2,
            k3,
            k4,
            k5,
            k6: 0,
        }
    }

    /// Creates an [`EigrpKValues`] with explicit `k1..=k6` wide-metric coefficients.
    #[must_use]
    pub const fn new_wide(k1: u8, k2: u8, k3: u8, k4: u8, k5: u8, k6: u8) -> Self {
        Self {
            k1,
            k2,
            k3,
            k4,
            k5,
            k6,
        }
    }

    /// Returns `true` if all six K-values equal the RFC 7868 defaults (`1, 0, 1, 0, 0, 0`).
    #[must_use]
    pub const fn is_default(&self) -> bool {
        self.k1 == 1 && self.k2 == 0 && self.k3 == 1 && self.k4 == 0 && self.k5 == 0 && self.k6 == 0
    }
}

/// Single `network <prefix>` statement in an [`EigrpProcess`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EigrpNetwork {
    /// IPv4 network prefix matched against interface addresses.
    pub prefix: Ipv4Prefix,
}

impl EigrpNetwork {
    /// Creates an [`EigrpNetwork`] for `prefix`.
    #[must_use]
    pub const fn new(prefix: Ipv4Prefix) -> Self {
        Self { prefix }
    }
}

/// Per-interface EIGRP and link metric configuration attached to [`crate::NeutralInterface`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EigrpInterfaceConfig {
    /// Optional explicit EIGRP autonomous system number binding on this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// Whether EIGRP is explicitly passive on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive: bool,
    /// Configured interface bandwidth in kilobits per second (`bandwidth <kbps>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_kbps: Option<u32>,
    /// Configured interface delay in tens of microseconds (`delay <tens-of-usec>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_tens_usec: Option<u32>,
}

impl EigrpInterfaceConfig {
    /// Returns `true` if no EIGRP interface fields are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.asn.is_none()
            && !self.passive
            && self.bandwidth_kbps.is_none()
            && self.delay_tens_usec.is_none()
    }
}

/// Default EIGRP reliability component (`255` = 100% reliable).
pub const DEFAULT_EIGRP_RELIABILITY: u8 = 255;

/// Default EIGRP load component (`1` = minimum load).
pub const DEFAULT_EIGRP_LOAD: u8 = 1;

/// Default EIGRP MTU component (`1500` bytes).
pub const DEFAULT_EIGRP_MTU: u16 = 1500;

/// EIGRP 5-tuple seed metric (`default-metric <bw> <delay> <rel> <load> <mtu>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EigrpSeedMetric {
    /// Seed bandwidth in kbps.
    pub bandwidth_kbps: u32,
    /// Seed delay in tens of microseconds.
    pub delay_tens_usec: u32,
    /// Link reliability (`1..=255`).
    pub reliability: u8,
    /// Effective link load (`1..=255`).
    pub load: u8,
    /// Maximum transmission unit in bytes.
    pub mtu: u16,
}

impl Default for EigrpSeedMetric {
    fn default() -> Self {
        Self {
            bandwidth_kbps: DEFAULT_EIGRP_BANDWIDTH_KBPS,
            delay_tens_usec: DEFAULT_EIGRP_DELAY_TENS_USEC,
            reliability: DEFAULT_EIGRP_RELIABILITY,
            load: DEFAULT_EIGRP_LOAD,
            mtu: DEFAULT_EIGRP_MTU,
        }
    }
}

/// Per-source-AS EIGRP redistribution configuration (`redistribute eigrp <asn> [metric ...] [route-map <rm>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EigrpRedistributeEntry {
    /// Optional explicit seed metric; falls back to process `default_metric` or RFC 7868 default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<EigrpSeedMetric>,
    /// Optional route-map filtering redistributed routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_map: Option<String>,
}

/// Vendor-neutral EIGRP routing process configuration (`router eigrp <asn>`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EigrpProcess {
    /// VRF owning this EIGRP process (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_name")]
    pub vrf: String,
    /// EIGRP autonomous system number (`1..=65535`).
    pub asn: u32,
    /// Explicit EIGRP router ID, if configured (`eigrp router-id <ip>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    /// Composite metric weight coefficients (defaults to `1, 0, 1, 0, 0`).
    #[serde(default, skip_serializing_if = "EigrpKValues::is_default")]
    pub k_values: EigrpKValues,
    /// Network statements enabling EIGRP on matching interfaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<EigrpNetwork>,
    /// Interfaces explicitly marked passive (`passive-interface <iface>`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub passive_interfaces: BTreeSet<String>,
    /// Whether `passive-interface default` is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive_interface_default: bool,
    /// Interfaces explicitly marked active (`no passive-interface <iface>`) when default is passive.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub active_interfaces: BTreeSet<String>,
    /// Whether directly connected routes are redistributed as EIGRP external routes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    /// Whether static routes are redistributed as EIGRP external routes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_static: bool,
    /// Whether BGP routes are redistributed as EIGRP external routes (iBGP requires `bgp.redistribute_internal`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_bgp: bool,
    /// Optional process-level `default-metric` seed used when redistribution omits an explicit metric.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_metric: Option<EigrpSeedMetric>,
    /// Multiple distinct EIGRP source ASes redistributed into this process, keyed by source ASN
    /// so redistributing several EIGRP ASes simultaneously never overwrites earlier entries.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub redistribute_eigrp: BTreeMap<u32, EigrpRedistributeEntry>,
    /// Administrative distance for internal EIGRP routes (default `90`).
    #[serde(default = "default_eigrp_internal_ad")]
    pub internal_ad: u8,
    /// Administrative distance for external EIGRP routes (default `170`).
    #[serde(default = "default_eigrp_external_ad")]
    pub external_ad: u8,
    /// Optional EIGRP `metric rib-scale <scale>` divisor applied when installing metrics into the RIB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rib_scale: Option<u8>,
    /// Whether EIGRP classful `auto-summary` aggregation is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_summary: bool,
    /// Optional route-map filtering `redistribute connected` (#2070).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_connected_policy: Option<String>,
    /// Optional route-map filtering `redistribute static` (#2070).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_static_policy: Option<String>,
    /// Optional route-map filtering `redistribute bgp` (#2070).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_bgp_policy: Option<String>,
    /// Whether OSPF routes are redistributed as EIGRP external routes (LV#24).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_ospf: bool,
    /// Optional route-map filtering `redistribute ospf` (LV#24).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redistribute_ospf_policy: Option<String>,
    /// Whether RFC 7868 §5.6 64-bit wide metrics (named-mode `router eigrp <WORD>`) are enabled (LV#15).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wide_metrics: bool,
}

impl EigrpProcess {
    /// Creates a new [`EigrpProcess`] in the default VRF with standard RFC 7868 defaults.
    #[must_use]
    pub fn new(asn: u32) -> Self {
        Self {
            vrf: DEFAULT_VRF.to_string(),
            asn,
            router_id: None,
            k_values: EigrpKValues::default(),
            networks: Vec::new(),
            passive_interfaces: BTreeSet::new(),
            passive_interface_default: false,
            active_interfaces: BTreeSet::new(),
            redistribute_connected: false,
            redistribute_static: false,
            redistribute_bgp: false,
            default_metric: None,
            redistribute_eigrp: BTreeMap::new(),
            internal_ad: DEFAULT_EIGRP_INTERNAL_AD,
            external_ad: DEFAULT_EIGRP_EXTERNAL_AD,
            rib_scale: None,
            auto_summary: false,
            redistribute_connected_policy: None,
            redistribute_static_policy: None,
            redistribute_bgp_policy: None,
            redistribute_ospf: false,
            redistribute_ospf_policy: None,
            wide_metrics: false,
        }
    }

    /// Resolves the effective [`EigrpSeedMetric`] for a redistributed route when
    /// an explicit clause metric may be omitted (`explicit -> default_metric -> Default`).
    #[must_use]
    pub fn effective_seed_metric(&self, explicit: Option<EigrpSeedMetric>) -> EigrpSeedMetric {
        explicit.or(self.default_metric).unwrap_or_default()
    }

    /// Registers redistribution from another EIGRP autonomous system without overwriting
    /// entries for other distinct AS numbers.
    pub fn add_redistribute_eigrp(&mut self, source_asn: u32, entry: EigrpRedistributeEntry) {
        self.redistribute_eigrp.insert(source_asn, entry);
    }

    /// Returns `true` if `iface_name` is passive for this EIGRP process.
    #[must_use]
    pub fn is_interface_passive(
        &self,
        iface_name: &str,
        iface_cfg: Option<&EigrpInterfaceConfig>,
    ) -> bool {
        if iface_cfg.is_some_and(|c| c.passive) {
            return true;
        }
        if self.passive_interface_default {
            !self.active_interfaces.contains(iface_name)
        } else {
            self.passive_interfaces.contains(iface_name)
        }
    }

    /// Returns `true` if `addr` is matched by any `network` statement on this EIGRP process.
    #[must_use]
    pub fn matches_ipv4(&self, addr: Ipv4Addr) -> bool {
        self.networks
            .iter()
            .any(|net| ipv4_prefix_contains(net.prefix, addr))
    }
}

/// Vendor-neutral RIP routing process configuration (`router rip`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RipProcess {
    /// VRF owning this RIP process (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_name")]
    pub vrf: String,
    /// RIP protocol version (`1` or `2`; defaults to `2`).
    #[serde(default = "default_rip_version")]
    pub version: u8,
    /// Network statements enabling RIP on matching interfaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<Ipv4Prefix>,
    /// Interfaces explicitly marked passive (`passive-interface <iface>`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub passive_interfaces: BTreeSet<String>,
    /// Whether `passive-interface default` is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive_interface_default: bool,
    /// Interfaces explicitly marked active (`no passive-interface <iface>`) when default is passive.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub active_interfaces: BTreeSet<String>,
    /// Whether directly connected routes are redistributed into RIP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    /// Whether static routes are redistributed into RIP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_static: bool,
    /// Administrative distance for RIP routes (default `120`).
    #[serde(default = "default_rip_admin_distance")]
    pub admin_distance: u8,
    /// Optional `default-metric <1..=16>` seed hop count for redistributed routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_metric: Option<u8>,
}

impl Default for RipProcess {
    fn default() -> Self {
        Self::new()
    }
}

impl RipProcess {
    /// Creates a new `RIPv2` [`RipProcess`] in the default VRF with AD `120`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            vrf: DEFAULT_VRF.to_string(),
            version: DEFAULT_RIP_VERSION,
            networks: Vec::new(),
            passive_interfaces: BTreeSet::new(),
            passive_interface_default: false,
            active_interfaces: BTreeSet::new(),
            redistribute_connected: false,
            redistribute_static: false,
            admin_distance: DEFAULT_RIP_ADMIN_DISTANCE,
            default_metric: None,
        }
    }

    /// Returns `true` if `iface_name` is passive for this RIP process.
    #[must_use]
    pub fn is_interface_passive(&self, iface_name: &str) -> bool {
        if self.passive_interface_default {
            !self.active_interfaces.contains(iface_name)
        } else {
            self.passive_interfaces.contains(iface_name)
        }
    }

    /// Returns `true` if `addr` is matched by any `network` statement on this RIP process.
    #[must_use]
    pub fn matches_ipv4(&self, addr: Ipv4Addr) -> bool {
        self.networks
            .iter()
            .any(|prefix| ipv4_prefix_contains(*prefix, addr))
    }
}

/// Returns `true` if `addr` falls within `prefix`.
#[must_use]
pub const fn ipv4_prefix_contains(prefix: Ipv4Prefix, addr: Ipv4Addr) -> bool {
    let len = prefix.prefix_len();
    if len == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - len);
    (prefix.addr().to_bits() & mask) == (addr.to_bits() & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eigrp_defaults_and_passive_helpers() {
        let mut proc = EigrpProcess::new(100);
        assert_eq!(proc.vrf, DEFAULT_VRF);
        assert_eq!(proc.asn, 100);
        assert_eq!(proc.k_values, EigrpKValues::default());
        assert!(proc.k_values.is_default());
        assert_eq!(proc.internal_ad, 90);
        assert_eq!(proc.external_ad, 170);

        proc.passive_interfaces.insert("Loopback0".to_string());
        assert!(proc.is_interface_passive("Loopback0", None));
        assert!(!proc.is_interface_passive("GigabitEthernet0/0", None));

        let iface_cfg = EigrpInterfaceConfig {
            passive: true,
            ..EigrpInterfaceConfig::default()
        };
        assert!(proc.is_interface_passive("GigabitEthernet0/0", Some(&iface_cfg)));

        proc.passive_interface_default = true;
        proc.active_interfaces
            .insert("GigabitEthernet0/1".to_string());
        assert!(proc.is_interface_passive("GigabitEthernet0/0", None));
        assert!(!proc.is_interface_passive("GigabitEthernet0/1", None));

        proc.networks.push(EigrpNetwork::new(
            "192.0.2.0/24".parse().expect("valid prefix"),
        ));
        assert!(proc.matches_ipv4(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(!proc.matches_ipv4(Ipv4Addr::new(198, 51, 100, 1)));
    }

    #[test]
    fn rip_defaults_and_helpers() {
        let mut rip = RipProcess::default();
        assert_eq!(rip.vrf, DEFAULT_VRF);
        assert_eq!(rip.version, 2);
        assert_eq!(rip.admin_distance, 120);

        rip.networks
            .push("198.51.100.0/24".parse().expect("valid prefix"));
        assert!(rip.matches_ipv4(Ipv4Addr::new(198, 51, 100, 42)));
        assert!(!rip.matches_ipv4(Ipv4Addr::new(203, 0, 113, 1)));

        rip.passive_interfaces.insert("Loopback0".to_string());
        assert!(rip.is_interface_passive("Loopback0"));
        assert!(!rip.is_interface_passive("Ethernet1"));

        rip.passive_interface_default = true;
        rip.active_interfaces.insert("Ethernet1".to_string());
        assert!(!rip.is_interface_passive("Ethernet1"));
        assert!(rip.is_interface_passive("Ethernet2"));
    }

    #[test]
    fn serde_round_trip_and_zero_prefix_contains() {
        let mut proc = EigrpProcess::new(65001);
        proc.k_values = EigrpKValues::new(1, 0, 1, 1, 0);
        assert!(!proc.k_values.is_default());
        let json = serde_json::to_string(&proc).expect("serialize");
        let back: EigrpProcess = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(proc, back);

        assert!(ipv4_prefix_contains(
            "0.0.0.0/0".parse().expect("default"),
            Ipv4Addr::new(203, 0, 113, 9)
        ));
        assert!(EigrpInterfaceConfig::default().is_empty());
    }
}
