//! Core device system identity domain (`SystemIdentity`).

use crate::stp::DeviceRole;
use serde::{Deserialize, Serialize};

/// Core device identity and global forwarding flags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemIdentity {
    /// Device hostname, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Optional functional device role in the network topology.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_role: Option<DeviceRole>,
    /// Optional explicit IP forwarding toggle (`false` for pure L2 switches / end-hosts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_forwarding: Option<bool>,
}

impl SystemIdentity {
    /// Returns `true` when all identity fields are unset.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.hostname.is_none() && self.device_role.is_none() && self.ip_forwarding.is_none()
    }
}
