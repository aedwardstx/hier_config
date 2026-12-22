//! Vendor-neutral Network Access Control (NAC / 802.1X / MAB) intermediate
//! representation.
//!
//! Models per-switchport 802.1X / MAC Authentication Bypass (MAB) policy
//! ([`SwitchportNacPolicy`]), port authorization control state
//! ([`NacPortControl`]), and named AAA authorization user roles
//! ([`NacUserRole`]).

use serde::{Deserialize, Serialize};

/// 802.1X / port-based NAC authorization control state for a switchport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NacPortControl {
    /// Dynamic authentication required before traffic is authorized (`auto`).
    Auto,
    /// Port is unconditionally authorized without authentication (`force-authorized` / `authorized`).
    ForceAuthorized,
    /// Port is unconditionally unauthorized (`force-unauthorized` / `unauthorized`).
    ForceUnauthorized,
}

/// Per-switchport Network Access Control (802.1X / MAB) policy.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchportNacPolicy {
    /// Whether IEEE 802.1X PAE authenticator is enabled on this port.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dot1x_enabled: bool,
    /// Whether MAC Authentication Bypass (MAB / MAC-based auth) is enabled on this port.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mab_enabled: bool,
    /// Port authorization control mode (`auto`, `force-authorized`, `force-unauthorized`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_control: Option<NacPortControl>,
    /// Ordered authentication method priority list (e.g. `["dot1x", "mab"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_priority: Vec<String>,
    /// Reauthentication period in seconds (`reauth-period` / `timer reauthenticate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauth_period_secs: Option<u32>,
    /// Cached reauthentication period in seconds (`cached-reauth-period`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_reauth_period_secs: Option<u32>,
    /// Whether periodic reauthentication is enabled (`authentication periodic`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub periodic_reauth: bool,
    /// RADIUS / authentication server timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_timeout_secs: Option<u16>,
    /// 802.1X EAPOL transmit period (`tx-period`) in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_period_secs: Option<u16>,
    /// Maximum 802.1X reauthentication requests (`max-reauth-req` / `max-requests`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_reauth_req: Option<u8>,
    /// Action taken when AAA servers are unreachable (`server dead action ...` / `critical-auth`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_auth_action: Option<String>,
    /// Action taken when AAA servers recover (`server alive action ...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_alive_action: Option<String>,
    /// Controlled traffic direction (`in` or `both`, e.g. HP `ProCurve` `controlled-direction`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controlled_direction: Option<String>,
    /// Unauthorized / guest / fallback VLAN ID (`unauth-vid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unauth_vlan: Option<u16>,
    /// Authorized default VLAN ID (`auth-vid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_vlan: Option<u16>,
    /// 802.1X supplicant timeout in seconds (`supplicant-timeout`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplicant_timeout_secs: Option<u16>,
    /// MAC-based authentication logoff period in seconds (`logoff-period`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logoff_period_secs: Option<u32>,
    /// Port authentication host mode (`multi-auth`, `multi-domain`, `multi-host`, `single-host`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_mode: Option<String>,
    /// Explicit authentication method order (`authentication order mab dot1x`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_order: Vec<String>,
    /// Whether reauthentication timer is driven by AAA server (`authentication timer reauthenticate server`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reauth_server: bool,
    /// Maximum 802.1X authenticator clients (`client-limit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_limit: Option<u16>,
    /// Maximum MAC-based authentication addresses (`addr-limit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr_limit: Option<u16>,
    /// 802.1X quiet period in seconds (`quiet-period`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_period_secs: Option<u16>,
    /// 802.1X authentication retries (`retries`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<u8>,
}

impl SwitchportNacPolicy {
    /// Returns `true` when no NAC policy fields are set.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.dot1x_enabled
            && !self.mab_enabled
            && self.port_control.is_none()
            && self.auth_priority.is_empty()
            && self.reauth_period_secs.is_none()
            && self.cached_reauth_period_secs.is_none()
            && !self.periodic_reauth
            && self.server_timeout_secs.is_none()
            && self.tx_period_secs.is_none()
            && self.max_reauth_req.is_none()
            && self.critical_auth_action.is_none()
            && self.server_alive_action.is_none()
            && self.controlled_direction.is_none()
            && self.unauth_vlan.is_none()
            && self.auth_vlan.is_none()
            && self.supplicant_timeout_secs.is_none()
            && self.logoff_period_secs.is_none()
            && self.host_mode.is_none()
            && self.auth_order.is_empty()
            && !self.reauth_server
            && self.client_limit.is_none()
            && self.addr_limit.is_none()
            && self.quiet_period_secs.is_none()
            && self.retries.is_none()
    }
}

/// Named AAA authorization user role (e.g. HP `ProCurve` `aaa authorization user-role name <name>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NacUserRole {
    /// Canonical user-role name.
    #[serde(default)]
    pub name: String,
    /// Optional assigned VLAN ID (`vlan-id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_id: Option<u16>,
    /// Optional assigned tagged VLAN IDs (`vlan-id-tagged`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vlan_id_tagged: Vec<u16>,
    /// Optional assigned untagged VLAN name (`vlan-name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_name: Option<String>,
    /// Optional assigned tagged VLAN names (`vlan-name-tagged`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vlan_name_tagged: Vec<String>,
    /// Optional named ACL / traffic policy attached to the role (`policy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Optional captive portal profile name attached to the role (`captive-portal-profile`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captive_portal_profile: Option<String>,
    /// Optional role-specific reauthentication period in seconds (`reauth-period`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauth_period_secs: Option<u32>,
    /// Optional role-specific cached reauthentication period in seconds (`cached-reauth-period`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_reauth_period_secs: Option<u32>,
    /// Optional role-specific logoff period in seconds (`logoff-period`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logoff_period_secs: Option<u32>,
}

impl NacUserRole {
    /// Creates an empty [`NacUserRole`] with the given canonical name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            vlan_id: None,
            vlan_id_tagged: Vec::new(),
            vlan_name: None,
            vlan_name_tagged: Vec::new(),
            policy: None,
            captive_portal_profile: None,
            reauth_period_secs: None,
            cached_reauth_period_secs: None,
            logoff_period_secs: None,
        }
    }
}
