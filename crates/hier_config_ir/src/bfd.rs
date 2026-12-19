//! Vendor-independent Bidirectional Forwarding Detection (BFD, RFC 5880 / RFC 5882)
//! IR models and timer negotiation helpers.

use serde::{Deserialize, Serialize};

/// Control-plane protocol client bound to a BFD session (RFC 5880 / RFC 5882).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BfdProtocolBinding {
    /// OSPF / `OSPFv3` client.
    Ospf,
    /// IS-IS client.
    Isis,
    /// EIGRP client.
    Eigrp,
    /// BGP client.
    Bgp,
    /// Static route next-hop tracking client.
    Static,
}

/// Vendor-independent BFD liveness detection timer parameters (RFC 5880).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BfdTimers {
    /// Desired minimum transmit interval in milliseconds (`> 0`).
    pub desired_min_tx_ms: u32,
    /// Required minimum receive interval in milliseconds (`> 0`).
    pub required_min_rx_ms: u32,
    /// Failure detection multiplier (`>= 1`; commonly `3`).
    pub detect_multiplier: u8,
    /// Whether BFD echo mode is enabled on this endpoint.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub echo_mode: bool,
}

impl Default for BfdTimers {
    fn default() -> Self {
        Self {
            desired_min_tx_ms: 50,
            required_min_rx_ms: 50,
            detect_multiplier: 3,
            echo_mode: false,
        }
    }
}

impl BfdTimers {
    /// Creates a [`BfdTimers`] configuration with explicit TX/RX intervals and multiplier.
    #[must_use]
    pub const fn new(
        desired_min_tx_ms: u32,
        required_min_rx_ms: u32,
        detect_multiplier: u8,
        echo_mode: bool,
    ) -> Self {
        Self {
            desired_min_tx_ms,
            required_min_rx_ms,
            detect_multiplier,
            echo_mode,
        }
    }

    /// Creates a symmetric [`BfdTimers`] from a single `minimum_interval_ms` (e.g. Junos
    /// `bfd-liveness-detection minimum-interval`) with default multiplier `3`.
    #[must_use]
    pub const fn from_minimum_interval(minimum_interval_ms: u32, multiplier: Option<u8>) -> Self {
        Self {
            desired_min_tx_ms: minimum_interval_ms,
            required_min_rx_ms: minimum_interval_ms,
            detect_multiplier: match multiplier {
                Some(m) => m,
                None => 3,
            },
            echo_mode: false,
        }
    }

    /// Returns `true` if TX/RX intervals and detection multiplier are all non-zero.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.desired_min_tx_ms > 0 && self.required_min_rx_ms > 0 && self.detect_multiplier > 0
    }
}

/// Named vendor-independent BFD timer/authentication profile (`bfd-template` / `bfd profile`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BfdProfile {
    /// Profile or template name.
    #[serde(default)]
    pub name: String,
    /// Timer settings provided by this profile.
    #[serde(default)]
    pub timers: BfdTimers,
    /// Optional shared authentication key / keychain name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_key: Option<String>,
}

/// Per-interface or per-protocol-interface BFD configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceBfdConfig {
    /// Whether BFD liveness detection is enabled on this interface/protocol binding.
    #[serde(default)]
    pub enabled: bool,
    /// Optional explicit per-interface BFD timers overriding any referenced profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timers: Option<BfdTimers>,
    /// Optional named [`BfdProfile`] referenced by this interface (`bfd-template <name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

impl InterfaceBfdConfig {
    /// Creates an enabled [`InterfaceBfdConfig`] with default/inherited timers.
    #[must_use]
    pub const fn enabled() -> Self {
        Self {
            enabled: true,
            timers: None,
            profile: None,
        }
    }
}

/// Negotiated bidirectional BFD session parameters per RFC 5880 §6.8.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BfdNegotiatedSession {
    /// Effective transmit interval from local to remote (`max(local.tx, remote.rx)`).
    pub tx_local_to_remote_ms: u32,
    /// Effective transmit interval from remote to local (`max(remote.tx, local.rx)`).
    pub tx_remote_to_local_ms: u32,
    /// Effective failure detection time on the local endpoint (`local.mult * tx_remote_to_local`).
    pub local_detect_time_ms: u32,
    /// Effective failure detection time on the remote endpoint (`remote.mult * tx_local_to_remote`).
    pub remote_detect_time_ms: u32,
    /// Whether both endpoints agree on echo mode.
    pub echo_enabled: bool,
}

/// Reason two BFD endpoints cannot establish a compatible session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BfdCompatibilityError {
    /// Local BFD timers have a zero interval or zero multiplier.
    InvalidLocalTimers,
    /// Remote BFD timers have a zero interval or zero multiplier.
    InvalidRemoteTimers,
    /// Endpoints are bound to different control-plane protocols.
    ProtocolBindingMismatch,
    /// Endpoints have mismatched BFD authentication keys.
    AuthenticationMismatch,
}

/// Resolves effective [`BfdTimers`] with precedence: interface override -> named profile -> default.
#[must_use]
pub fn resolve_bfd_timers(
    interface_override: Option<BfdTimers>,
    profile: Option<&BfdProfile>,
) -> BfdTimers {
    interface_override
        .or_else(|| profile.map(|p| p.timers))
        .unwrap_or_default()
}

/// Validates compatibility and negotiates RFC 5880 §6.8.3 BFD session timers between two peers.
///
/// # Errors
///
/// Returns [`BfdCompatibilityError`] if either peer has invalid timers, mismatched protocol
/// bindings, or mismatched authentication credentials.
pub fn negotiate_bfd_session(
    local_timers: BfdTimers,
    local_protocol: BfdProtocolBinding,
    local_auth: Option<&str>,
    remote_timers: BfdTimers,
    remote_protocol: BfdProtocolBinding,
    remote_auth: Option<&str>,
) -> Result<BfdNegotiatedSession, BfdCompatibilityError> {
    if !local_timers.is_valid() {
        return Err(BfdCompatibilityError::InvalidLocalTimers);
    }
    if !remote_timers.is_valid() {
        return Err(BfdCompatibilityError::InvalidRemoteTimers);
    }
    if local_protocol != remote_protocol {
        return Err(BfdCompatibilityError::ProtocolBindingMismatch);
    }
    if local_auth != remote_auth {
        return Err(BfdCompatibilityError::AuthenticationMismatch);
    }

    let tx_local_to_remote_ms = local_timers
        .desired_min_tx_ms
        .max(remote_timers.required_min_rx_ms);
    let tx_remote_to_local_ms = remote_timers
        .desired_min_tx_ms
        .max(local_timers.required_min_rx_ms);
    let local_detect_time_ms =
        tx_remote_to_local_ms.saturating_mul(u32::from(local_timers.detect_multiplier));
    let remote_detect_time_ms =
        tx_local_to_remote_ms.saturating_mul(u32::from(remote_timers.detect_multiplier));

    Ok(BfdNegotiatedSession {
        tx_local_to_remote_ms,
        tx_remote_to_local_ms,
        local_detect_time_ms,
        remote_detect_time_ms,
        echo_enabled: local_timers.echo_mode && remote_timers.echo_mode,
    })
}
