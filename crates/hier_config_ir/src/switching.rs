//! Layer 2 switching domain (`SwitchingConfig`).

use crate::evpn::MlagDomain;
use crate::nfv_sdwan::TransparentBridgeChain;
use crate::schema::NeutralVlan;
use crate::stp::StpConfig;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Device-level LLDP / LLDP-MED neighbor-discovery configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LldpConfig {
    /// Interfaces enabled for LLDP (e.g., `"all"`, `"ge-0/0/0"`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub interfaces: BTreeSet<String>,
    /// Optional LLDP port-ID subtype (e.g., `"interface-name"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_id_subtype: Option<String>,
    /// Optional LLDP port-description type (e.g., `"interface-alias"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_description_type: Option<String>,
    /// Interfaces enabled for LLDP-MED (e.g., `"all"`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub med_interfaces: BTreeSet<String>,
}

/// Device-level Layer 2 switching configuration (VLANs, STP, MLAG/vPC, transparent bridges, LLDP).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchingConfig {
    /// Defined VLANs keyed by VLAN ID.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub vlans: BTreeMap<u16, NeutralVlan>,
    /// Optional device-level Spanning Tree Protocol configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stp: Option<StpConfig>,
    /// Optional MLAG / Cisco NX-OS vPC domain configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlag: Option<MlagDomain>,
    /// Transparent L2/SFC bump-in-the-wire NFV bridge chains configured on this device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transparent_bridges: Vec<TransparentBridgeChain>,
    /// Optional device-level LLDP / LLDP-MED configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lldp: Option<Box<LldpConfig>>,
}

impl SwitchingConfig {
    /// Returns `true` when all switching sub-fields are empty/unset.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vlans.is_empty()
            && self.stp.is_none()
            && self.mlag.is_none()
            && self.transparent_bridges.is_empty()
            && self.lldp.is_none()
    }

    /// Shrinks internal collection capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        self.transparent_bridges.shrink_to_fit();
    }
}
