//! Spanning Tree Protocol (STP / RSTP / MSTP) configuration models and
//! device role metadata for [`NeutralConfig`](crate::NeutralConfig).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// IEEE 802.1D / 802.1w default bridge priority (`32768`).
pub const DEFAULT_STP_BRIDGE_PRIORITY: u16 = 32_768;

/// IEEE 802.1D / 802.1w default port priority (`128`).
pub const DEFAULT_STP_PORT_PRIORITY: u8 = 128;

/// Default STP port path cost (IEEE 802.1D 1 Gbps short path cost = `4`).
pub const DEFAULT_STP_PORT_COST: u32 = 4;

/// Canonical functional role of a network device in a topology snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    /// Pure Layer 3 router.
    Router,
    /// Pure Layer 2 switching bridge (no transit IP forwarding).
    L2Switch,
    /// Multilayer Layer 2 / Layer 3 switch (SVI routing + L2 switching).
    L2L3Switch,
    /// Stateful/stateless security firewall appliance.
    Firewall,
    /// L4/L7 application load balancer / ADC.
    LoadBalancer,
    /// SD-WAN edge router / branch gateway.
    SdWanEdge,
    /// Linux end-host or software router container.
    LinuxHost,
    /// Generic NFV / virtual network function element.
    NfvElement,
}

impl DeviceRole {
    /// Returns the canonical `snake_case` role identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Router => "router",
            Self::L2Switch => "l2_switch",
            Self::L2L3Switch => "l2_l3_switch",
            Self::Firewall => "firewall",
            Self::LoadBalancer => "load_balancer",
            Self::SdWanEdge => "sd_wan_edge",
            Self::LinuxHost => "linux_host",
            Self::NfvElement => "nfv_element",
        }
    }
}

impl fmt::Display for DeviceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Spanning Tree Protocol operating mode.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum StpMode {
    /// Cisco Per-VLAN Spanning Tree Plus (IEEE 802.1D per VLAN).
    Pvst,
    /// Rapid Per-VLAN Spanning Tree Plus (IEEE 802.1w per VLAN).
    #[default]
    RapidPvst,
    /// Multiple Spanning Tree Protocol (IEEE 802.1s).
    Mstp,
    /// Spanning Tree Protocol administratively disabled on the device.
    Disabled,
}

impl StpMode {
    /// Returns the canonical `snake_case` mode name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pvst => "pvst",
            Self::RapidPvst => "rapid_pvst",
            Self::Mstp => "mstp",
            Self::Disabled => "disabled",
        }
    }
}

impl fmt::Display for StpMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Device-level Spanning Tree Protocol configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StpConfig {
    /// Operating STP mode (`pvst`, `rapid_pvst`, `mstp`, or `disabled`).
    #[serde(default)]
    pub mode: StpMode,
    /// Optional global bridge priority (multiple of 4096; defaults to `32768`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_priority: Option<u16>,
    /// Per-VLAN bridge priority overrides keyed by VLAN ID (`1..=4094`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vlan_priorities: BTreeMap<u16, u16>,
    /// Optional explicit bridge MAC address used as deterministic root-bridge tie-breaker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_mac: Option<String>,
    /// Optional BPDU protection auto-recovery timeout in seconds (`spanning-tree bpdu-protection-timeout`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bpdu_protection_timeout_secs: Option<u16>,
    /// Per-VLAN STP hello-time overrides in seconds (`spanning-tree vlan <id> hello-time <secs>`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vlan_hello_times: BTreeMap<u16, u8>,
}

impl StpConfig {
    /// Creates a new [`StpConfig`] with the given [`StpMode`].
    #[must_use]
    pub const fn new(mode: StpMode) -> Self {
        Self {
            mode,
            bridge_priority: None,
            vlan_priorities: BTreeMap::new(),
            bridge_mac: None,
            bpdu_protection_timeout_secs: None,
            vlan_hello_times: BTreeMap::new(),
        }
    }

    /// Returns the effective bridge priority for `vlan` (checking per-VLAN override,
    /// then global `bridge_priority`, then [`DEFAULT_STP_BRIDGE_PRIORITY`]).
    #[must_use]
    pub fn effective_priority(&self, vlan: u16) -> u16 {
        self.vlan_priorities
            .get(&vlan)
            .copied()
            .or(self.bridge_priority)
            .unwrap_or(DEFAULT_STP_BRIDGE_PRIORITY)
    }

    /// Sets the global bridge priority.
    #[must_use]
    pub const fn with_bridge_priority(mut self, priority: u16) -> Self {
        self.bridge_priority = Some(priority);
        self
    }

    /// Sets a per-VLAN bridge priority override.
    #[must_use]
    pub fn with_vlan_priority(mut self, vlan: u16, priority: u16) -> Self {
        self.vlan_priorities.insert(vlan, priority);
        self
    }

    /// Sets the explicit bridge MAC address tie-breaker.
    #[must_use]
    pub fn with_bridge_mac(mut self, mac: impl Into<String>) -> Self {
        self.bridge_mac = Some(mac.into());
        self
    }
}

/// Per-interface Spanning Tree Protocol configuration.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StpInterfaceConfig {
    /// Optional STP port priority (`0..=240`, typically multiples of 16; default `128`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_priority: Option<u8>,
    /// Optional explicit STP path cost for this interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<u32>,
    /// Whether STP `PortFast` / edge port mode is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub portfast: bool,
    /// Whether STP `PortFast` trunk mode (`spanning-tree portfast trunk`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub portfast_trunk: bool,
    /// Whether BPDU Guard is enabled on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bpdu_guard: bool,
    /// Whether BPDU Filter is enabled on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bpdu_filter: bool,
    /// Whether Root Guard is enabled on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub root_guard: bool,
    /// Whether Loop Guard is enabled on this interface.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub loop_guard: bool,
    /// Whether NX-OS STP Bridge Assurance (`spanning-tree port type network`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub network_port: bool,
}

impl StpInterfaceConfig {
    /// Returns `true` when no non-default STP interface settings are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.port_priority.is_none()
            && self.cost.is_none()
            && !self.portfast
            && !self.portfast_trunk
            && !self.bpdu_guard
            && !self.bpdu_filter
            && !self.root_guard
            && !self.loop_guard
            && !self.network_port
    }

    /// Returns the effective port priority (falling back to [`DEFAULT_STP_PORT_PRIORITY`]).
    #[must_use]
    pub fn effective_port_priority(&self) -> u8 {
        self.port_priority.unwrap_or(DEFAULT_STP_PORT_PRIORITY)
    }

    /// Returns the effective port cost (falling back to [`DEFAULT_STP_PORT_COST`]).
    #[must_use]
    pub fn effective_cost(&self) -> u32 {
        self.cost.unwrap_or(DEFAULT_STP_PORT_COST)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_role_display_and_serde() {
        let roles = [
            (DeviceRole::Router, "router"),
            (DeviceRole::L2Switch, "l2_switch"),
            (DeviceRole::L2L3Switch, "l2_l3_switch"),
            (DeviceRole::Firewall, "firewall"),
            (DeviceRole::LoadBalancer, "load_balancer"),
            (DeviceRole::SdWanEdge, "sd_wan_edge"),
            (DeviceRole::LinuxHost, "linux_host"),
            (DeviceRole::NfvElement, "nfv_element"),
        ];
        for (role, expected) in roles {
            assert_eq!(role.as_str(), expected);
            assert_eq!(role.to_string(), expected);
            let json = serde_json::to_string(&role).expect("serialize role");
            assert_eq!(json, format!("\"{expected}\""));
            let back: DeviceRole = serde_json::from_str(&json).expect("deserialize role");
            assert_eq!(back, role);
        }
    }

    #[test]
    fn stp_mode_and_config_helpers() {
        assert_eq!(StpMode::Pvst.to_string(), "pvst");
        assert_eq!(StpMode::RapidPvst.to_string(), "rapid_pvst");
        assert_eq!(StpMode::Mstp.to_string(), "mstp");
        assert_eq!(StpMode::Disabled.to_string(), "disabled");

        let cfg = StpConfig::new(StpMode::RapidPvst)
            .with_bridge_priority(8192)
            .with_vlan_priority(10, 4096)
            .with_bridge_mac("00:11:22:33:44:55");
        assert_eq!(cfg.effective_priority(10), 4096);
        assert_eq!(cfg.effective_priority(20), 8192);
        assert_eq!(
            StpConfig::default().effective_priority(10),
            DEFAULT_STP_BRIDGE_PRIORITY
        );

        let empty_iface = StpInterfaceConfig::default();
        assert!(empty_iface.is_empty());
        assert_eq!(
            empty_iface.effective_port_priority(),
            DEFAULT_STP_PORT_PRIORITY
        );
        assert_eq!(empty_iface.effective_cost(), DEFAULT_STP_PORT_COST);

        let tuned = StpInterfaceConfig {
            port_priority: Some(64),
            cost: Some(19),
            portfast: true,
            portfast_trunk: false,
            bpdu_guard: true,
            bpdu_filter: false,
            root_guard: true,
            loop_guard: false,
            network_port: false,
        };
        assert!(!tuned.is_empty());
        assert_eq!(tuned.effective_port_priority(), 64);
        assert_eq!(tuned.effective_cost(), 19);
    }
}
