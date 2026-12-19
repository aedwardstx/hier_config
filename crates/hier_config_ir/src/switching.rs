//! Layer 2 switching domain (`SwitchingConfig`).

use crate::evpn::MlagDomain;
use crate::nfv_sdwan::TransparentBridgeChain;
use crate::schema::NeutralVlan;
use crate::stp::StpConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Device-level Layer 2 switching configuration (VLANs, STP, MLAG/vPC, transparent bridges).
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
}

impl SwitchingConfig {
    /// Returns `true` when all switching sub-fields are empty/unset.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vlans.is_empty()
            && self.stp.is_none()
            && self.mlag.is_none()
            && self.transparent_bridges.is_empty()
    }

    /// Shrinks internal collection capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        self.transparent_bridges.shrink_to_fit();
    }
}
