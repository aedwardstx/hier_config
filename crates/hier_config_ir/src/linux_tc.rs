//! Linux network stack policy-routing (`ip rule`), netfilter mangle/mark, and
//! Linux Traffic Control (`tc` qdisc, class, filter, and packet-fate actions)
//! vendor-neutral IR models.

use crate::policy_fwd::NatDirection;
use crate::primitives::{IpPrefix, IpProtocol, PortRange};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Action executed when a [`LinuxPolicyRule`] (`ip rule`) matches a packet.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LinuxRuleAction {
    /// Perform route lookup in the specified routing table / VRF name.
    Lookup {
        /// Routing table or VRF name (e.g. `"main"`, `"100"`, `"wan2"`).
        table: String,
    },
    /// Silently drop the packet (`blackhole` -> `NullRouted`).
    Blackhole,
    /// Reject the packet as unreachable (`unreachable` -> `NoRoute`).
    Unreachable,
}

/// Linux policy-based routing rule (`ip rule add pref <p> ...`).
///
/// Evaluated in ascending `priority` order before falling back to the main
/// routing table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxPolicyRule {
    /// Rule preference / priority (lower numbers are evaluated first).
    pub priority: u32,
    /// Optional source prefix selector (`from <prefix>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_prefix: Option<IpPrefix>,
    /// Optional destination prefix selector (`to <prefix>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_prefix: Option<IpPrefix>,
    /// Optional netfilter / skb firewall mark selector (`fwmark <mark>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<u32>,
    /// Optional ingress interface selector (`iif <iface>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iif: Option<String>,
    /// Action taken when all configured selectors match.
    pub action: LinuxRuleAction,
}

/// Netfilter `iptables *mangle` / `nftables` packet-marking rule.
///
/// Evaluated on ingress before `ip rule` lookup so marked packets can select
/// alternate routing tables or `QoS` classes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxMangleRule {
    /// Optional ingress interface scope (`-i <iface>`). `None` matches any interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Packet header predicate.
    #[serde(default)]
    pub matcher: TcMatch,
    /// Optional firewall mark value to stamp on matching packets (`--set-mark`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_mark: Option<u32>,
    /// Optional 6-bit DSCP value (`0..=63`) to stamp on matching packets (`--set-dscp`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_dscp: Option<u8>,
}

/// Kind of Linux `tc` queueing discipline (qdisc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcQdiscKind {
    /// Hierarchical Token Bucket (`htb`).
    Htb,
    /// Token Bucket Filter (`tbf`).
    Tbf,
    /// Fair Queue Controlled Delay (`fq_codel`).
    FqCodel,
    /// Priority scheduler (`prio`).
    Prio,
    /// Network Emulator (`netem`).
    Netem,
    /// Legacy ingress qdisc (`ingress`, handle `ffff:`).
    Ingress,
    /// Unified ingress/egress classifier-action qdisc (`clsact`, handle `ffff:`).
    Clsact,
    /// Stochastic Fairness Queueing (`sfq`).
    Sfq,
}

impl TcQdiscKind {
    /// Returns the canonical `tc` CLI keyword for this qdisc kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Htb => "htb",
            Self::Tbf => "tbf",
            Self::FqCodel => "fq_codel",
            Self::Prio => "prio",
            Self::Netem => "netem",
            Self::Ingress => "ingress",
            Self::Clsact => "clsact",
            Self::Sfq => "sfq",
        }
    }
}

/// Linux `tc qdisc` attachment on an interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcQdisc {
    /// Network interface name (e.g. `"eth0"`).
    pub interface: String,
    /// Qdisc handle (e.g. `"1:"`, `"10:"`, `"ffff:"`).
    pub handle: String,
    /// Optional parent handle/classid (`None` indicates root or `clsact`/`ingress`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Queueing discipline algorithm.
    pub kind: TcQdiscKind,
    /// Optional default minor class for unclassified traffic (e.g. HTB `default 30`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_class: Option<String>,
    /// Optional `netem` artificial delay in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u32>,
    /// Optional `netem` packet loss percentage scaled by 100 (e.g. `150` = `1.50%`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_pct_x100: Option<u32>,
}

/// Linux `tc class` definition (e.g. HTB class with guaranteed rate and ceiling).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcClass {
    /// Network interface name.
    pub interface: String,
    /// Class identifier (`classid`, e.g. `"1:10"`).
    pub handle: String,
    /// Parent qdisc or class handle (e.g. `"1:"` or `"1:1"`).
    pub parent: String,
    /// Guaranteed rate in bits per second (`rate`).
    pub rate_bps: u64,
    /// Optional maximum burst/ceiling rate in bits per second (`ceil`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceil_bps: Option<u64>,
    /// Optional scheduling priority (`prio`, lower = higher priority).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
}

/// Attachment direction for a [`TcFilter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcDirection {
    /// Ingress hook (`tc filter ... ingress` / `parent ffff:`).
    Ingress,
    /// Egress hook (`tc filter ... egress` / `parent 1:`).
    Egress,
}

/// Packet-header and metadata match predicate for a [`TcFilter`] or [`LinuxMangleRule`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcMatch {
    /// Optional source IP CIDR prefix (`src_ip`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_prefix: Option<IpPrefix>,
    /// Optional destination IP CIDR prefix (`dst_ip`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_prefix: Option<IpPrefix>,
    /// Optional IP protocol (`ip_proto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<IpProtocol>,
    /// Optional source L4 port or range (`src_port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<PortRange>,
    /// Optional destination L4 port or range (`dst_port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<PortRange>,
    /// Optional 6-bit DSCP value (`0..=63`, e.g. `46` for EF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
    /// Optional skb firewall mark (`fwmark` / `handle <mark> fw`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<u32>,
}

/// Packet-fate, rewrite, policing, or `QoS` classification action executed by a [`TcFilter`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TcAction {
    /// Drop the matching packet (`action drop` / `gact drop`).
    Drop,
    /// Redirect the packet to `target_iface` (`action mirred egress redirect dev <iface>`).
    MirredRedirect {
        /// Target interface name receiving the redirected packet.
        target_iface: String,
    },
    /// Stateless L3 NAT rewrite (`action nat ingress|egress ...`).
    Nat {
        /// Source or destination rewrite direction.
        direction: NatDirection,
        /// Replacement IP address.
        translated_ip: IpAddr,
    },
    /// Stamp the kernel skb firewall mark (`action skbedit mark <mark>`).
    SkbEditMark(u32),
    /// Rewrite the IP DSCP field (`0..=63`).
    SetDscp(u8),
    /// Token-bucket traffic policer (`action police rate <bps> drop|continue`).
    Police {
        /// Policing rate limit in bits per second.
        rate_bps: u64,
        /// Whether packets exceeding `rate_bps` are dropped (`true`) or passed (`false`).
        exceed_drop: bool,
    },
    /// Classify the packet into a `tc` class handle (`flowid <handle>` / `classid <handle>`).
    Classify(String),
}

/// Linux `tc filter` rule attached to an interface in either [`TcDirection::Ingress`]
/// or [`TcDirection::Egress`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcFilter {
    /// Network interface name.
    pub interface: String,
    /// Ingress or egress hook.
    pub direction: TcDirection,
    /// Filter preference / priority (`pref` / `prio`, lower evaluated first).
    pub priority: u32,
    /// Packet header/metadata match predicate.
    #[serde(default)]
    pub matcher: TcMatch,
    /// Ordered list of actions executed when `matcher` matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<TcAction>,
}

/// Container for all Linux Traffic Control (`tc`) configuration on a device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxTrafficControl {
    /// Configured `tc qdisc` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub qdiscs: Vec<TcQdisc>,
    /// Configured `tc class` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<TcClass>,
    /// Configured `tc filter` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<TcFilter>,
}

impl LinuxTrafficControl {
    /// Returns `true` when no qdiscs, classes, or filters are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.qdiscs.is_empty() && self.classes.is_empty() && self.filters.is_empty()
    }
}
