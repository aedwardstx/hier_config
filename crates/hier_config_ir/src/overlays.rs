//! Overlays, tunneling, traffic engineering, and PBR domain (`OverlayTeConfig`).

use crate::evpn::{EvpnType2Route, VxlanVniConfig};
use crate::mpls::MplsConfig;
use crate::nfv_sdwan::SdWanOverlayConfig;
use crate::policy_fwd::PbrPolicy;
use crate::srv6::Srv6Config;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Device-level overlay, MPLS/SRv6 traffic engineering, SD-WAN, and PBR configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayTeConfig {
    /// VXLAN L2/L3 VNI mappings keyed by VNI ID.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub vxlan_vnis: BTreeMap<u32, VxlanVniConfig>,
    /// Locally originated EVPN Type-2 (MAC/IP) advertisements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_evpn_type2_routes: Vec<EvpnType2Route>,
    /// Optional device-level MPLS, `SR-MPLS`, `LDP`, `RSVP-TE`, and `SR-TE` config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpls: Option<Box<MplsConfig>>,
    /// Optional device-level `SRv6` (RFC 8986 / RFC 9800 `uSID`) config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srv6: Option<Box<Srv6Config>>,
    /// Optional SD-WAN overlay and application-aware path selection configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdwan_overlay: Option<SdWanOverlayConfig>,
    /// Configured Policy-Based Routing (PBR) policies keyed by name.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub pbr_policies: BTreeMap<String, PbrPolicy>,
}

impl OverlayTeConfig {
    /// Returns `true` when all overlay/TE fields are empty/unset.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vxlan_vnis.is_empty()
            && self.local_evpn_type2_routes.is_empty()
            && self.mpls.is_none()
            && self.srv6.is_none()
            && self.sdwan_overlay.is_none()
            && self.pbr_policies.is_empty()
    }

    /// Shrinks internal collection capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        self.local_evpn_type2_routes.shrink_to_fit();
        if let Some(sdwan) = &mut self.sdwan_overlay {
            sdwan.path_policies.shrink_to_fit();
            for policy in &mut sdwan.path_policies {
                policy.preferred_colors.shrink_to_fit();
                policy.backup_colors.shrink_to_fit();
            }
        }
        for policy in self.pbr_policies.values_mut() {
            policy.entries.shrink_to_fit();
        }
    }
}
