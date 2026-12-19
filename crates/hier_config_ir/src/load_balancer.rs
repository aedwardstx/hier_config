//! Vendor-neutral VIP / Pool load-balancing IR models (F5 BIG-IP, A10 ACOS,
//! `HAProxy`, and Envoy-style virtual servers and backend pools).

use crate::schema::DEFAULT_VRF;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

const fn default_true() -> bool {
    true
}

const fn default_weight() -> u32 {
    1
}

fn default_vrf_name() -> String {
    DEFAULT_VRF.to_string()
}

/// Backend selection algorithm for a [`LoadBalancerPool`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LbAlgorithm {
    /// Equal-weight sequential distribution across healthy pool members.
    #[default]
    RoundRobin,
    /// Weighted sequential distribution proportional to [`PoolMember::weight`].
    WeightedRoundRobin,
    /// Route new connections to the healthy member with the fewest active connections.
    LeastConnections,
    /// Deterministic hash on client source IP address.
    SourceIpHash,
}

impl LbAlgorithm {
    /// Returns the canonical `snake_case` string representation of this algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round_robin",
            Self::WeightedRoundRobin => "weighted_round_robin",
            Self::LeastConnections => "least_connections",
            Self::SourceIpHash => "source_ip_hash",
        }
    }
}

/// Single backend server member inside a [`LoadBalancerPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolMember {
    /// Backend server IP address (IPv4 or IPv6).
    pub address: IpAddr,
    /// Backend service L4 port (`0` preserves the incoming destination port).
    pub port: u16,
    /// Relative scheduling weight (defaults to `1`).
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Administrative status (`true` = enabled, `false` = disabled/drained).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional [`crate::TrackObject`] ID gating this member's health status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_id: Option<u32>,
}

impl PoolMember {
    /// Creates an enabled [`PoolMember`] with default weight `1` and no tracker.
    #[must_use]
    pub const fn new(address: IpAddr, port: u16) -> Self {
        Self {
            address,
            port,
            weight: 1,
            enabled: true,
            track_id: None,
        }
    }

    /// Sets the relative scheduling weight for this member.
    #[must_use]
    pub const fn with_weight(mut self, weight: u32) -> Self {
        self.weight = weight;
        self
    }

    /// Sets the administrative enable state for this member.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Associates an object tracker ID with this member's health state.
    #[must_use]
    pub const fn with_track_id(mut self, track_id: u32) -> Self {
        self.track_id = Some(track_id);
        self
    }
}

/// Named backend server pool referenced by one or more [`VirtualServer`]s.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadBalancerPool {
    /// Canonical pool / service-group / backend name.
    #[serde(default)]
    pub name: String,
    /// Ordered backend pool members.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<PoolMember>,
    /// Load-balancing distribution algorithm.
    #[serde(default)]
    pub algorithm: LbAlgorithm,
    /// Optional health-check monitor profile name (e.g. `http`, `https`, `tcp`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_monitor: Option<String>,
}

impl LoadBalancerPool {
    /// Creates an empty [`LoadBalancerPool`] with [`LbAlgorithm::RoundRobin`].
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            members: Vec::new(),
            algorithm: LbAlgorithm::RoundRobin,
            health_monitor: None,
        }
    }
}

/// Source NAT (SNAT) translation behavior applied by a [`VirtualServer`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SnatMode {
    /// Preserve the original client source IP address.
    #[default]
    None,
    /// Rewrite the client source IP to the load balancer's egress interface IP.
    Automap,
    /// Rewrite the client source IP to an explicit SNAT pool address.
    Pool(IpAddr),
}

/// Vendor-neutral load-balancer virtual server (VIP) definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualServer {
    /// Canonical virtual-server / frontend name.
    #[serde(default)]
    pub name: String,
    /// VRF owning this virtual server (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_name")]
    pub vrf: String,
    /// Virtual IP address exposed to clients.
    pub vip: IpAddr,
    /// Optional L4 destination port (`None` matches any port).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vip_port: Option<u16>,
    /// Optional IP protocol number (e.g. `6` = TCP, `17` = UDP; `None` matches any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<u8>,
    /// Name of the target [`LoadBalancerPool`].
    pub pool_name: String,
    /// Source NAT behavior applied when forwarding to backend members.
    #[serde(default)]
    pub snat: SnatMode,
    /// Administrative status (`true` = enabled, `false` = disabled).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional IPv4 ACL name restricting permitted client source traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_filter_acl: Option<String>,
    /// When `true`, blocks self-hairpinning (`flow.src_ip == member.address`),
    /// matching AWS Network Load Balancer client-IP preservation semantics.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deny_self_hairpin: bool,
    /// Full list of SNAT pool member IPs when a multi-IP SNAT pool is attached (#3243).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snat_pool_ips: Vec<IpAddr>,
}

impl VirtualServer {
    /// Creates an enabled [`VirtualServer`] in [`DEFAULT_VRF`] with [`SnatMode::None`].
    #[must_use]
    pub fn new(name: impl Into<String>, vip: IpAddr, pool_name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            vrf: DEFAULT_VRF.to_string(),
            vip,
            vip_port: None,
            protocol: None,
            pool_name: pool_name.into(),
            snat: SnatMode::None,
            enabled: true,
            source_filter_acl: None,
            deny_self_hairpin: false,
            snat_pool_ips: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn lb_models_round_trip_serde() {
        let member = PoolMember::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)), 8080)
            .with_weight(3)
            .with_enabled(true)
            .with_track_id(10);
        let mut pool = LoadBalancerPool::new("web-pool");
        pool.algorithm = LbAlgorithm::WeightedRoundRobin;
        pool.health_monitor = Some("http".to_string());
        pool.members.push(member);

        let mut vs = VirtualServer::new(
            "web-vip",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            "web-pool",
        );
        vs.vip_port = Some(443);
        vs.protocol = Some(6);
        vs.snat = SnatMode::Automap;
        vs.source_filter_acl = Some("CLIENT_ALLOW".to_string());

        let pool_json = serde_json::to_string(&pool).expect("serialize pool");
        let pool_back: LoadBalancerPool = serde_json::from_str(&pool_json).expect("deserialize");
        assert_eq!(pool, pool_back);
        assert_eq!(pool.algorithm.as_str(), "weighted_round_robin");

        let vs_json = serde_json::to_string(&vs).expect("serialize vs");
        let vs_back: VirtualServer = serde_json::from_str(&vs_json).expect("deserialize");
        assert_eq!(vs, vs_back);

        let snat_pool = SnatMode::Pool(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        let snat_json = serde_json::to_string(&snat_pool).expect("serialize snat");
        let snat_back: SnatMode = serde_json::from_str(&snat_json).expect("deserialize");
        assert_eq!(snat_pool, snat_back);

        assert_eq!(LbAlgorithm::RoundRobin.as_str(), "round_robin");
        assert_eq!(LbAlgorithm::LeastConnections.as_str(), "least_connections");
        assert_eq!(LbAlgorithm::SourceIpHash.as_str(), "source_ip_hash");
    }
}
