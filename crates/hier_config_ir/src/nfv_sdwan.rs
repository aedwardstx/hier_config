//! Vendor-neutral IR models for transparent L2/SFC bump-in-the-wire NFV
//! chaining and SD-WAN overlay / SLA path selection.

use crate::primitives::IpPrefix;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Transparent Layer 2 / Service Function Chaining (SFC) bump-in-the-wire
/// bridge pairing an ingress and egress interface on an inline NFV appliance
/// (e.g. transparent vFW, IPS, or WAN optimizer) without Layer 3 IP addresses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransparentBridgeChain {
    /// Canonical chain or virtual-wire name.
    pub name: String,
    /// Ingress interface name on the NFV node.
    pub ingress_iface: String,
    /// Egress interface name on the NFV node.
    pub egress_iface: String,
    /// Optional inline ACL name evaluated as traffic traverses this bridge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_acl: Option<String>,
    /// Optional set of 802.1Q VLAN IDs permitted across this bridge (empty allows all).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub vlan_filter: BTreeSet<u16>,
    /// Optional DSCP codepoint rewrite applied to permitted traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite_dscp: Option<u8>,
    /// Whether traffic fails open (`true`) or closed (`false`) if inline policy is unavailable.
    #[serde(default)]
    pub fail_open: bool,
}

impl TransparentBridgeChain {
    /// Creates a new [`TransparentBridgeChain`] bridging `ingress_iface` and `egress_iface`.
    pub fn new(
        name: impl Into<String>,
        ingress_iface: impl Into<String>,
        egress_iface: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            ingress_iface: ingress_iface.into(),
            egress_iface: egress_iface.into(),
            inline_acl: None,
            vlan_filter: BTreeSet::new(),
            rewrite_dscp: None,
            fail_open: false,
        }
    }

    /// Attaches an inline ACL name evaluated on packets traversing this chain.
    #[must_use]
    pub fn with_inline_acl(mut self, acl_name: impl Into<String>) -> Self {
        self.inline_acl = Some(acl_name.into());
        self
    }

    /// Restricts this bridge chain to the given 802.1Q VLAN IDs.
    #[must_use]
    pub fn with_vlan_filter(mut self, vlans: impl IntoIterator<Item = u16>) -> Self {
        self.vlan_filter = vlans.into_iter().collect();
        self
    }

    /// Configures a DSCP rewrite value for permitted packets traversing this chain.
    #[must_use]
    pub const fn with_rewrite_dscp(mut self, dscp: u8) -> Self {
        self.rewrite_dscp = Some(dscp);
        self
    }

    /// Sets fail-open behavior (`true` = pass on missing policy, `false` = fail closed).
    #[must_use]
    pub const fn with_fail_open(mut self, fail_open: bool) -> Self {
        self.fail_open = fail_open;
        self
    }
}

/// Overlay fabric peering topology for an SD-WAN edge device.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SdWanTopologyMode {
    /// Every SD-WAN edge peers with every other edge sharing a transport color.
    #[default]
    FullMesh,
    /// Spokes peer only with designated hub devices; hubs may peer with spokes and hubs.
    HubAndSpoke {
        /// Canonical device names of designated hub routers.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        hubs: BTreeSet<String>,
    },
}

/// Real-time or modeled transport link SLA telemetry metrics for an SD-WAN overlay tunnel.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct LinkSlaMetrics {
    /// Observed one-way or RTT latency in milliseconds.
    pub latency_ms: u32,
    /// Observed packet loss in hundredths of a percent (`100` = `1.00%`).
    pub loss_pct_x100: u32,
    /// Observed jitter in milliseconds.
    pub jitter_ms: u32,
}

impl LinkSlaMetrics {
    /// Creates a new [`LinkSlaMetrics`] sample.
    pub const fn new(latency_ms: u32, loss_pct_x100: u32, jitter_ms: u32) -> Self {
        Self {
            latency_ms,
            loss_pct_x100,
            jitter_ms,
        }
    }
}

/// Named SD-WAN Service Level Agreement (SLA) threshold class.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdWanSlaClass {
    /// SLA class name (e.g. `"voice"`, `"business-critical"`).
    pub name: String,
    /// Maximum acceptable latency in milliseconds.
    pub max_latency_ms: u32,
    /// Maximum acceptable packet loss in hundredths of a percent (`100` = `1.00%`).
    pub max_loss_pct_x100: u32,
    /// Maximum acceptable jitter in milliseconds.
    pub max_jitter_ms: u32,
}

impl SdWanSlaClass {
    /// Creates a new [`SdWanSlaClass`] with the given thresholds.
    pub fn new(
        name: impl Into<String>,
        max_latency_ms: u32,
        max_loss_pct_x100: u32,
        max_jitter_ms: u32,
    ) -> Self {
        Self {
            name: name.into(),
            max_latency_ms,
            max_loss_pct_x100,
            max_jitter_ms,
        }
    }

    /// Returns `true` if `metrics` satisfy all latency, loss, and jitter bounds.
    pub const fn is_satisfied_by(&self, metrics: LinkSlaMetrics) -> bool {
        metrics.latency_ms <= self.max_latency_ms
            && metrics.loss_pct_x100 <= self.max_loss_pct_x100
            && metrics.jitter_ms <= self.max_jitter_ms
    }
}

/// Application-aware SD-WAN path selection policy matching traffic by DSCP and/or
/// destination prefix and steering it across preferred or backup transport colors.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdWanPathPolicy {
    /// Policy name.
    pub name: String,
    /// Optional DSCP codepoint selector (`0..=63`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_dscp: Option<u8>,
    /// Optional destination IP prefix selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_dst_prefix: Option<IpPrefix>,
    /// Name of the [`SdWanSlaClass`] required by this policy.
    pub sla_class: String,
    /// Ordered list of preferred transport tunnel colors (e.g. `["mpls"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preferred_colors: Vec<String>,
    /// Ordered list of backup transport tunnel colors used on SLA degradation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_colors: Vec<String>,
}

impl SdWanPathPolicy {
    /// Creates a new [`SdWanPathPolicy`] referencing `sla_class`.
    pub fn new(name: impl Into<String>, sla_class: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            match_dscp: None,
            match_dst_prefix: None,
            sla_class: sla_class.into(),
            preferred_colors: Vec::new(),
            backup_colors: Vec::new(),
        }
    }

    /// Sets the DSCP codepoint match criterion.
    #[must_use]
    pub const fn with_match_dscp(mut self, dscp: u8) -> Self {
        self.match_dscp = Some(dscp);
        self
    }

    /// Sets the destination prefix match criterion.
    #[must_use]
    pub const fn with_match_dst_prefix(mut self, prefix: IpPrefix) -> Self {
        self.match_dst_prefix = Some(prefix);
        self
    }

    /// Sets the ordered preferred transport tunnel colors.
    #[must_use]
    pub fn with_preferred_colors(
        mut self,
        colors: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.preferred_colors = colors.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the ordered backup transport tunnel colors.
    #[must_use]
    pub fn with_backup_colors(
        mut self,
        colors: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.backup_colors = colors.into_iter().map(Into::into).collect();
        self
    }
}

/// Per-device SD-WAN overlay and application-aware routing configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdWanOverlayConfig {
    /// Numeric SD-WAN site identifier.
    pub site_id: u32,
    /// Stable overlay system IP address (analogous to Cisco SD-WAN `system-ip`).
    pub system_ip: IpAddr,
    /// Overlay peering mode (`FullMesh` or `HubAndSpoke`).
    #[serde(default)]
    pub topology_mode: SdWanTopologyMode,
    /// Mapping from local WAN transport interface name to tunnel color name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tunnel_colors: BTreeMap<String, String>,
    /// Defined SLA threshold classes keyed by class name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sla_classes: BTreeMap<String, SdWanSlaClass>,
    /// Ordered application-aware path selection policies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_policies: Vec<SdWanPathPolicy>,
}

impl SdWanOverlayConfig {
    /// Creates a new [`SdWanOverlayConfig`] with `FullMesh` topology mode.
    pub const fn new(site_id: u32, system_ip: IpAddr) -> Self {
        Self {
            site_id,
            system_ip,
            topology_mode: SdWanTopologyMode::FullMesh,
            tunnel_colors: BTreeMap::new(),
            sla_classes: BTreeMap::new(),
            path_policies: Vec::new(),
        }
    }

    /// Overrides the SD-WAN overlay topology mode.
    #[must_use]
    pub fn with_topology_mode(mut self, mode: SdWanTopologyMode) -> Self {
        self.topology_mode = mode;
        self
    }

    /// Maps a local WAN transport interface to an overlay tunnel color.
    #[must_use]
    pub fn with_tunnel_color(
        mut self,
        interface: impl Into<String>,
        color: impl Into<String>,
    ) -> Self {
        self.tunnel_colors.insert(interface.into(), color.into());
        self
    }

    /// Registers a named [`SdWanSlaClass`] on this device.
    #[must_use]
    pub fn with_sla_class(mut self, sla_class: SdWanSlaClass) -> Self {
        self.sla_classes.insert(sla_class.name.clone(), sla_class);
        self
    }

    /// Appends an ordered [`SdWanPathPolicy`] to this device.
    #[must_use]
    pub fn with_path_policy(mut self, policy: SdWanPathPolicy) -> Self {
        self.path_policies.push(policy);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::Ipv4Prefix;
    use std::net::Ipv4Addr;

    #[test]
    fn transparent_bridge_chain_builders_and_serde_roundtrip() {
        let chain = TransparentBridgeChain::new("vfw-wire-1", "Eth1", "Eth2")
            .with_inline_acl("INLINE_POLICY")
            .with_vlan_filter([10, 20])
            .with_rewrite_dscp(46)
            .with_fail_open(true);

        assert_eq!(chain.name, "vfw-wire-1");
        assert_eq!(chain.ingress_iface, "Eth1");
        assert_eq!(chain.egress_iface, "Eth2");
        assert_eq!(chain.inline_acl.as_deref(), Some("INLINE_POLICY"));
        assert!(chain.vlan_filter.contains(&10));
        assert_eq!(chain.rewrite_dscp, Some(46));
        assert!(chain.fail_open);

        let json = serde_json::to_string(&chain).expect("serialize");
        let parsed: TransparentBridgeChain = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, chain);
    }

    #[test]
    fn sdwan_overlay_config_sla_satisfaction_and_serde_roundtrip() {
        let sla = SdWanSlaClass::new("voice", 50, 100, 15);
        assert!(sla.is_satisfied_by(LinkSlaMetrics::new(20, 10, 5)));
        assert!(sla.is_satisfied_by(LinkSlaMetrics::new(50, 100, 15)));
        assert!(!sla.is_satisfied_by(LinkSlaMetrics::new(51, 0, 0)));
        assert!(!sla.is_satisfied_by(LinkSlaMetrics::new(10, 101, 0)));
        assert!(!sla.is_satisfied_by(LinkSlaMetrics::new(10, 0, 16)));

        let dst = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("v4"));
        let policy = SdWanPathPolicy::new("voice-sla", "voice")
            .with_match_dscp(46)
            .with_match_dst_prefix(dst)
            .with_preferred_colors(["mpls"])
            .with_backup_colors(["biz-internet"]);

        let overlay = SdWanOverlayConfig::new(100, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
            .with_topology_mode(SdWanTopologyMode::HubAndSpoke {
                hubs: BTreeSet::from(["hub1".to_string()]),
            })
            .with_tunnel_color("GigabitEthernet0/0", "mpls")
            .with_tunnel_color("GigabitEthernet0/1", "biz-internet")
            .with_sla_class(sla)
            .with_path_policy(policy);

        let json = serde_json::to_string(&overlay).expect("serialize");
        let parsed: SdWanOverlayConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, overlay);
    }
}
