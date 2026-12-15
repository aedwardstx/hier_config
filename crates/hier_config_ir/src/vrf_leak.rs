//! Advanced OSPF configuration models and cross-VRF route leaking / RIB-group
//! IR types.
//!
//! Kept in a dedicated module so [`crate::schema::NeutralConfig`] stays
//! modular and conflict-free across concurrent protocol work.

use crate::primitives::{IpPrefix, Ipv4Prefix};
use crate::routing::OspfArea;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// OSPF area type governing Type-3 inter-area and Type-5/7 external LSA flooding.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum OspfAreaType {
    /// Standard OSPF area (allows intra-area, inter-area, and Type-5 external LSAs).
    #[default]
    Normal,
    /// Stub area (`area <id> stub`): blocks Type-5 external LSAs; ABR injects Type-3 default.
    Stub,
    /// Totally stubby area (`area <id> stub no-summary`): blocks Type-3 and Type-5; ABR injects Type-3 default.
    TotallyStubby,
    /// Not-So-Stubby Area (`area <id> nssa`): blocks Type-5 external LSAs, allows Type-7 external LSAs.
    Nssa,
    /// Totally NSSA (`area <id> nssa no-summary`): blocks Type-3 and Type-5, allows Type-7; ABR injects Type-3 default.
    TotallyNssa,
}

impl OspfAreaType {
    /// Returns `true` for [`Self::Stub`] or [`Self::TotallyStubby`].
    #[must_use]
    pub const fn is_stub_family(self) -> bool {
        matches!(self, Self::Stub | Self::TotallyStubby)
    }

    /// Returns `true` for [`Self::Nssa`] or [`Self::TotallyNssa`].
    #[must_use]
    pub const fn is_nssa_family(self) -> bool {
        matches!(self, Self::Nssa | Self::TotallyNssa)
    }

    /// Returns `true` when Type-5 external LSAs are blocked from entering this area.
    #[must_use]
    pub const fn blocks_type5_external(self) -> bool {
        !matches!(self, Self::Normal)
    }

    /// Returns `true` when Type-3 inter-area summary LSAs (other than ABR default) are blocked.
    #[must_use]
    pub const fn blocks_inter_area_summary(self) -> bool {
        matches!(self, Self::TotallyStubby | Self::TotallyNssa)
    }

    /// Returns `true` when an ABR automatically originates a Type-3 `0.0.0.0/0` default route.
    #[must_use]
    pub const fn auto_originates_abr_default(self) -> bool {
        matches!(self, Self::Stub | Self::TotallyStubby | Self::TotallyNssa)
    }
}

/// Per-interface OSPF network type controlling subnet vs `/32` host advertisement.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum OspfNetworkType {
    /// Multi-access broadcast network (default for Ethernet interfaces).
    #[default]
    Broadcast,
    /// Point-to-point network (`ip ospf network point-to-point`): advertises full configured subnet.
    PointToPoint,
    /// Loopback interface default: advertises `/32` host route regardless of configured subnet mask.
    Loopback,
}

/// OSPF external LSA metric calculation mode (RFC 2328 §16.4).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum OspfExternalMetricType {
    /// Type-1 external (`E1`): cumulative internal OSPF cost + external metric; preferred over `E2`.
    E1,
    /// Type-2 external (`E2`, default): external metric only, tie-broken by internal cost to forwarder.
    #[default]
    E2,
}

/// OSPF `default-information originate` configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfDefaultOriginate {
    /// Originate `0.0.0.0/0` unconditionally (`default-information originate always`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub always: bool,
    /// Optional explicit external metric (defaults to `1` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
    /// External metric type (`E1` or `E2`, default `E2`).
    #[serde(default)]
    pub metric_type: OspfExternalMetricType,
    /// Optional route-map gating default origination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_map: Option<String>,
}

/// Protocol source redistributed into OSPF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OspfRedistributeSource {
    /// Directly connected routes.
    Connected,
    /// Static routes.
    Static,
    /// BGP routes (eBGP / iBGP).
    Bgp,
}

/// Per-source OSPF redistribution policy (`redistribute <src> [metric <m>] [metric-type 1|2] [route-map <rm>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfRedistributePolicy {
    /// Whether redistribution for this source is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// Optional route-map / route-policy filtering redistributed prefixes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_map: Option<String>,
    /// Optional explicit seed metric (defaults to `20` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
    /// External metric type (`E1` or `E2`, default `E2`).
    #[serde(default)]
    pub metric_type: OspfExternalMetricType,
}

/// Returns the canonical lookup key for [`OspfAdvancedConfig`] in
/// [`crate::schema::NeutralConfig::ospf_advanced`].
#[must_use]
pub fn ospf_advanced_key(vrf: &str, process_id: &str) -> String {
    format!("{vrf}:{process_id}")
}

/// Returns `true` if `iface_name` denotes a loopback interface across vendors.
#[must_use]
pub fn is_loopback_interface_name(iface_name: &str) -> bool {
    let lower = iface_name.to_ascii_lowercase();
    lower.starts_with("loopback") || lower.starts_with("lo")
}

/// `OSPFv2` virtual-link configuration (`area <transit-area> virtual-link <peer-rid>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfVirtualLink {
    /// Non-backbone transit area traversed by the virtual link.
    pub transit_area: OspfArea,
    /// OSPF router ID of the remote virtual-link endpoint.
    pub peer_router_id: Ipv4Addr,
}

/// OSPF ABR Type-3 summary range (`area <area> range <prefix> <mask> [not-advertise]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfAreaRange {
    /// Source OSPF area whose intra-area routes are summarized or suppressed.
    pub area_id: u32,
    /// Summary prefix covering intra-area routes in `area_id`.
    pub prefix: Ipv4Prefix,
    /// When `true`, suppresses Type-3 summary advertisement (`not-advertise`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_advertise: bool,
    /// Optional explicit summary cost (`cost <n>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<u32>,
}

/// Advanced OSPF configuration extending [`crate::routing::OspfProcess`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfAdvancedConfig {
    /// Per-area OSPF area type overrides (`Stub`, `TotallyStubby`, `Nssa`, `TotallyNssa`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub area_types: BTreeMap<u32, OspfAreaType>,
    /// NSSA areas configured with `no-redistribution` (blocks Type-7 origination on ABR).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub nssa_no_redistribution: BTreeSet<u32>,
    /// NSSA areas configured with `default-information-originate`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub nssa_default_originate: BTreeSet<u32>,
    /// Optional `default-information originate` configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_information_originate: Option<OspfDefaultOriginate>,
    /// Whether `max-metric router-lsa` (RFC 3137 stub-router / 65535 transit cost) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub max_metric_router_lsa: bool,
    /// Per-source redistribution policies (connected / static / bgp).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub redistribute_policies: BTreeMap<OspfRedistributeSource, OspfRedistributePolicy>,
    /// Per-interface OSPF network type overrides keyed by canonical interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ospf_network_type: BTreeMap<String, OspfNetworkType>,
    /// `OSPFv2` virtual links configured on this process (`area <transit> virtual-link <rid>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtual_links: Vec<OspfVirtualLink>,
    /// ABR Type-3 summary ranges (`area <id> range <prefix> <mask> [not-advertise]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub area_ranges: Vec<OspfAreaRange>,
}

impl OspfAdvancedConfig {
    /// Returns `true` when no advanced OSPF settings are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.area_types.is_empty()
            && self.nssa_no_redistribution.is_empty()
            && self.nssa_default_originate.is_empty()
            && self.default_information_originate.is_none()
            && !self.max_metric_router_lsa
            && self.redistribute_policies.is_empty()
            && self.ospf_network_type.is_empty()
            && self.virtual_links.is_empty()
            && self.area_ranges.is_empty()
    }

    /// Resolves the effective [`OspfAreaType`] for `area_id`, falling back to
    /// the basic `stub`/`nssa` flags on [`OspfArea`] when not overridden.
    #[must_use]
    pub fn effective_area_type(&self, area_id: u32, fallback: Option<&OspfArea>) -> OspfAreaType {
        if let Some(&ty) = self.area_types.get(&area_id) {
            return ty;
        }
        if let Some(area) = fallback {
            if area.stub {
                return OspfAreaType::Stub;
            }
            if area.nssa {
                return OspfAreaType::Nssa;
            }
        }
        OspfAreaType::Normal
    }

    /// Resolves the effective [`OspfNetworkType`] for `iface_name`.
    ///
    /// Loopback interfaces default to [`OspfNetworkType::Loopback`] unless
    /// explicitly overridden (e.g. `ip ospf network point-to-point`).
    #[must_use]
    pub fn effective_network_type(&self, iface_name: &str) -> OspfNetworkType {
        if let Some(&ty) = self.ospf_network_type.get(iface_name) {
            return ty;
        }
        if is_loopback_interface_name(iface_name) {
            OspfNetworkType::Loopback
        } else {
            OspfNetworkType::Broadcast
        }
    }

    /// Returns the configured redistribution route-map name for `source`, if any.
    #[must_use]
    pub fn redistribute_route_map(&self, source: OspfRedistributeSource) -> Option<&str> {
        self.redistribute_policies
            .get(&source)
            .and_then(|p| p.route_map.as_deref())
    }
}

/// Per-VRF BGP Route-Target leaking policy (`import`/`export` RTs + optional route-maps).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VrfLeakConfig {
    /// Canonical VRF name.
    pub vrf: String,
    /// Route targets imported into this VRF.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub import_route_targets: BTreeSet<String>,
    /// Route targets exported from this VRF.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub export_route_targets: BTreeSet<String>,
    /// Optional import route-map / route-policy filtering leaked routes entering this VRF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_route_map: Option<String>,
    /// Optional export route-map / route-policy filtering routes exported from this VRF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_route_map: Option<String>,
}

/// Vendor-neutral RIB-group definition for cross-VRF route installation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RibGroup {
    /// Rib-group name.
    pub name: String,
    /// Canonical source VRF name from which routes are leaked.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "export_rib")]
    pub source_vrf: Option<String>,
    /// Canonical target VRF names receiving leaked routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "import_ribs")]
    pub target_vrfs: Vec<String>,
    /// Optional import route-policy filtering leaked routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_policy: Option<String>,
}

impl RibGroup {
    /// Returns the canonical source VRF name for this rib-group, if determinable.
    #[must_use]
    pub fn source_vrf(&self) -> Option<&str> {
        self.source_vrf
            .as_deref()
            .or_else(|| self.target_vrfs.first().map(String::as_str))
    }

    /// Returns all canonical target VRF names (excluding the source VRF).
    #[must_use]
    pub fn target_vrfs(&self) -> Vec<&str> {
        let Some(src) = self.source_vrf() else {
            return Vec::new();
        };
        let mut targets = Vec::new();
        for vrf in &self.target_vrfs {
            let name = vrf.as_str();
            if name != src && !targets.contains(&name) {
                targets.push(name);
            }
        }
        targets
    }
}

/// Mechanism that produced a leaked cross-VRF route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VrfLeakMechanism {
    /// Automatic BGP Route-Target import/export match across VRFs.
    BgpRouteTarget {
        /// Matching route target community (e.g. `65001:100`).
        route_target: String,
    },
    /// Named RIB-group cross-VRF route installation.
    #[serde(alias = "junos_rib_group")]
    RibGroup {
        /// Name of the RIB-group.
        rib_group: String,
    },
}

/// Provenance record for a route leaked from `source_vrf` into `target_vrf`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CrossVrfRouteProvenance {
    /// VRF where the route originated.
    pub source_vrf: String,
    /// VRF where the leaked route was installed.
    pub target_vrf: String,
    /// Canonical destination prefix of the leaked route.
    pub prefix: IpPrefix,
    /// Leaking mechanism that installed the route.
    pub mechanism: VrfLeakMechanism,
}
