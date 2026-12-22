//! Core network primitives for vendor-neutral configuration modeling.
//!
//! Includes validated IPv4/IPv6 CIDR prefixes, L4 port ranges, IP protocol
//! identifiers, and TCP flag masks.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Error returned when parsing or constructing an IP prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixError {
    /// Input string did not contain a `/` separator.
    MissingPrefixLength,
    /// IP address portion could not be parsed.
    InvalidAddress,
    /// Prefix length portion could not be parsed as `u8`.
    InvalidPrefixLength,
    /// Prefix length exceeded the address family maximum (32 for IPv4, 128 for IPv6).
    PrefixLengthOutOfRange {
        /// Supplied prefix length.
        prefix_len: u8,
        /// Maximum valid prefix length for the address family.
        max_len: u8,
    },
}

impl fmt::Display for PrefixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefixLength => write!(f, "IP prefix must be formatted as <addr>/<len>"),
            Self::InvalidAddress => write!(f, "invalid IP address in prefix"),
            Self::InvalidPrefixLength => write!(f, "invalid prefix length"),
            Self::PrefixLengthOutOfRange {
                prefix_len,
                max_len,
            } => write!(
                f,
                "prefix length {prefix_len} exceeds maximum {max_len} for address family"
            ),
        }
    }
}

impl std::error::Error for PrefixError {}

/// An IPv4 address paired with a validated CIDR prefix length (`0..=32`).
///
macro_rules! impl_ip_prefix {
    ($name:ident, $addr:ty, $bits:ty, $max_len:expr) => {
        impl $name {
            /// Maximum valid CIDR prefix length.
            pub const MAX_PREFIX_LEN: u8 = $max_len;

            /// Constructs a validated CIDR prefix.
            ///
            /// # Errors
            ///
            /// Returns [`PrefixError::PrefixLengthOutOfRange`] when `prefix_len > Self::MAX_PREFIX_LEN`.
            pub const fn new(addr: $addr, prefix_len: u8) -> Result<Self, PrefixError> {
                if prefix_len > Self::MAX_PREFIX_LEN {
                    return Err(PrefixError::PrefixLengthOutOfRange {
                        prefix_len,
                        max_len: Self::MAX_PREFIX_LEN,
                    });
                }
                Ok(Self { addr, prefix_len })
            }

            /// Returns the stored address (including any host bits).
            pub const fn addr(self) -> $addr {
                self.addr
            }

            /// Returns the CIDR prefix length.
            pub const fn prefix_len(self) -> u8 {
                self.prefix_len
            }

            /// Returns the subnet mask as a bitmask integer.
            pub const fn mask_bits(self) -> $bits {
                if self.prefix_len == 0 {
                    0
                } else {
                    <$bits>::MAX << (Self::MAX_PREFIX_LEN - self.prefix_len)
                }
            }

            /// Returns the subnet mask as an address.
            pub const fn mask(self) -> $addr {
                <$addr>::from_bits(self.mask_bits())
            }

            /// Returns the canonical network address with host bits cleared.
            pub const fn network(self) -> $addr {
                <$addr>::from_bits(self.addr.to_bits() & self.mask_bits())
            }

            /// Returns a copy of this prefix with host bits cleared.
            #[must_use]
            pub const fn canonical(self) -> Self {
                Self {
                    addr: self.network(),
                    prefix_len: self.prefix_len,
                }
            }

            /// Returns `true` if `ip` falls inside this prefix.
            pub const fn contains(self, ip: $addr) -> bool {
                (ip.to_bits() & self.mask_bits()) == (self.addr.to_bits() & self.mask_bits())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                raw.parse::<Self>().map_err(serde::de::Error::custom)
            }
        }
    };
}

/// Unlike a normalized network-only type, `Ipv4Prefix` preserves the host bits
/// of `addr` so interface addresses (such as `192.0.2.1/24`) round-trip
/// losslessly while [`Self::network`] computes the canonical masked network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Prefix {
    addr: Ipv4Addr,
    prefix_len: u8,
}

impl_ip_prefix!(Ipv4Prefix, Ipv4Addr, u32, 32);

impl Ipv4Prefix {
    /// Returns the wildcard (inverse) mask as an [`Ipv4Addr`].
    pub const fn host_mask(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(!self.mask_bits())
    }

    /// Returns the broadcast address of this subnet.
    pub const fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.addr.to_bits() | !self.mask_bits())
    }
}

impl fmt::Display for Ipv4Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 15];
        let len = hier_config_simd::format_ipv4_u32_simd(self.addr.to_bits(), &mut buf);
        let addr_str = std::str::from_utf8(&buf[..len]).unwrap_or_else(|_| unreachable!());
        write!(f, "{addr_str}/{}", self.prefix_len)
    }
}

impl FromStr for Ipv4Prefix {
    type Err = PrefixError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr_str, len_str) = s
            .trim()
            .split_once('/')
            .ok_or(PrefixError::MissingPrefixLength)?;
        let addr_bits = hier_config_simd::parse_ipv4_simd(addr_str.as_bytes())
            .ok_or(PrefixError::InvalidAddress)?;
        let prefix_len = len_str
            .parse::<u8>()
            .map_err(|_| PrefixError::InvalidPrefixLength)?;
        Self::new(Ipv4Addr::from_bits(addr_bits), prefix_len)
    }
}

/// An IPv6 address paired with a validated CIDR prefix length (`0..=128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6Prefix {
    addr: Ipv6Addr,
    prefix_len: u8,
}

impl_ip_prefix!(Ipv6Prefix, Ipv6Addr, u128, 128);

impl fmt::Display for Ipv6Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl FromStr for Ipv6Prefix {
    type Err = PrefixError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr_str, len_str) = s
            .trim()
            .split_once('/')
            .ok_or(PrefixError::MissingPrefixLength)?;
        let addr = addr_str
            .parse::<Ipv6Addr>()
            .map_err(|_| PrefixError::InvalidAddress)?;
        let prefix_len = len_str
            .parse::<u8>()
            .map_err(|_| PrefixError::InvalidPrefixLength)?;
        Self::new(addr, prefix_len)
    }
}

/// Address-family agnostic IP prefix (IPv4 or IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpPrefix {
    /// IPv4 CIDR prefix.
    V4(Ipv4Prefix),
    /// IPv6 CIDR prefix.
    V6(Ipv6Prefix),
}

impl IpPrefix {
    /// Returns the CIDR prefix length.
    pub const fn prefix_len(self) -> u8 {
        match self {
            Self::V4(p) => p.prefix_len(),
            Self::V6(p) => p.prefix_len(),
        }
    }

    /// Returns the stored IP address.
    pub const fn addr(self) -> IpAddr {
        match self {
            Self::V4(p) => IpAddr::V4(p.addr()),
            Self::V6(p) => IpAddr::V6(p.addr()),
        }
    }

    /// Returns `true` if this is an IPv4 prefix.
    pub const fn is_ipv4(self) -> bool {
        matches!(self, Self::V4(_))
    }

    /// Returns `true` if this is an IPv6 prefix.
    pub const fn is_ipv6(self) -> bool {
        matches!(self, Self::V6(_))
    }

    /// Returns this prefix with host bits masked to zero.
    #[must_use]
    pub const fn canonical(self) -> Self {
        match self {
            Self::V4(p) => Self::V4(p.canonical()),
            Self::V6(p) => Self::V6(p.canonical()),
        }
    }
}

impl From<Ipv4Prefix> for IpPrefix {
    fn from(value: Ipv4Prefix) -> Self {
        Self::V4(value)
    }
}

impl From<Ipv6Prefix> for IpPrefix {
    fn from(value: Ipv6Prefix) -> Self {
        Self::V6(value)
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(p) => p.fmt(f),
            Self::V6(p) => p.fmt(f),
        }
    }
}

impl FromStr for IpPrefix {
    type Err = PrefixError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let (addr_str, len_str) = trimmed
            .split_once('/')
            .ok_or(PrefixError::MissingPrefixLength)?;
        let prefix_len = len_str
            .parse::<u8>()
            .map_err(|_| PrefixError::InvalidPrefixLength)?;
        if let Ok(v4) = addr_str.parse::<Ipv4Addr>() {
            return Ok(Self::V4(Ipv4Prefix::new(v4, prefix_len)?));
        }
        if let Ok(v6) = addr_str.parse::<Ipv6Addr>() {
            return Ok(Self::V6(Ipv6Prefix::new(v6, prefix_len)?));
        }
        Err(PrefixError::InvalidAddress)
    }
}

impl Serialize for IpPrefix {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for IpPrefix {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.parse::<Self>().map_err(serde::de::Error::custom)
    }
}

/// Error returned when constructing an invalid [`PortRange`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortRangeError {
    /// Range start port exceeded end port.
    InvertedBounds {
        /// Inclusive start port.
        start: u16,
        /// Inclusive end port.
        end: u16,
    },
}

impl fmt::Display for PortRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvertedBounds { start, end } => {
                write!(f, "port range start ({start}) exceeds end ({end})")
            }
        }
    }
}

impl std::error::Error for PortRangeError {}

/// Inclusive L4 port range (`start..=end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    /// Constructs a validated inclusive port range.
    ///
    /// # Errors
    ///
    /// Returns [`PortRangeError::InvertedBounds`] if `start > end`.
    pub const fn new(start: u16, end: u16) -> Result<Self, PortRangeError> {
        if start > end {
            return Err(PortRangeError::InvertedBounds { start, end });
        }
        Ok(Self { start, end })
    }

    /// Constructs a range matching a single port.
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    /// Constructs a range matching all possible L4 ports (`0..=65535`).
    pub const fn any() -> Self {
        Self {
            start: 0,
            end: u16::MAX,
        }
    }

    /// Returns the inclusive start port.
    pub const fn start(self) -> u16 {
        self.start
    }

    /// Returns the inclusive end port.
    pub const fn end(self) -> u16 {
        self.end
    }

    /// Returns `true` if `port` falls inside this inclusive range.
    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

/// IP protocol identifier for ACL and flow matching.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IpProtocol {
    /// Matches any IP protocol (`ip` / `ipv6`).
    #[default]
    Any,
    /// ICMP (protocol 1).
    Icmp,
    /// IGMP (protocol 2).
    Igmp,
    /// TCP (protocol 6).
    Tcp,
    /// UDP (protocol 17).
    Udp,
    /// GRE (protocol 47).
    Gre,
    /// ESP (protocol 50).
    Esp,
    /// AH (protocol 51).
    Ah,
    /// `ICMPv6` (protocol 58).
    Icmpv6,
    /// OSPF (protocol 89).
    Ospf,
    /// Arbitrary IANA IP protocol number.
    Number(u8),
}

impl IpProtocol {
    /// Returns the IANA IP protocol number, or `None` for [`Self::Any`].
    pub const fn to_number(self) -> Option<u8> {
        match self {
            Self::Any => None,
            Self::Icmp => Some(1),
            Self::Igmp => Some(2),
            Self::Tcp => Some(6),
            Self::Udp => Some(17),
            Self::Gre => Some(47),
            Self::Esp => Some(50),
            Self::Ah => Some(51),
            Self::Icmpv6 => Some(58),
            Self::Ospf => Some(89),
            Self::Number(n) => Some(n),
        }
    }

    /// Converts an IANA IP protocol number into its canonical [`IpProtocol`] variant.
    pub const fn from_number(number: u8) -> Self {
        match number {
            1 => Self::Icmp,
            2 => Self::Igmp,
            6 => Self::Tcp,
            17 => Self::Udp,
            47 => Self::Gre,
            50 => Self::Esp,
            51 => Self::Ah,
            58 => Self::Icmpv6,
            89 => Self::Ospf,
            other => Self::Number(other),
        }
    }
}

impl fmt::Display for IpProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => write!(f, "any"),
            Self::Icmp => write!(f, "icmp"),
            Self::Igmp => write!(f, "igmp"),
            Self::Tcp => write!(f, "tcp"),
            Self::Udp => write!(f, "udp"),
            Self::Gre => write!(f, "gre"),
            Self::Esp => write!(f, "esp"),
            Self::Ah => write!(f, "ah"),
            Self::Icmpv6 => write!(f, "icmpv6"),
            Self::Ospf => write!(f, "ospf"),
            Self::Number(n) => write!(f, "{n}"),
        }
    }
}

impl FromStr for IpProtocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let normalized = s.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "any" | "ip" | "ipv6" => Ok(Self::Any),
            "icmp" => Ok(Self::Icmp),
            "igmp" => Ok(Self::Igmp),
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "gre" => Ok(Self::Gre),
            "esp" => Ok(Self::Esp),
            "ah" | "ahp" => Ok(Self::Ah),
            "icmpv6" | "icmp6" => Ok(Self::Icmpv6),
            "ospf" => Ok(Self::Ospf),
            other => other
                .parse::<u8>()
                .map(Self::from_number)
                .map_err(|_| format!("unknown IP protocol: {s}")),
        }
    }
}

/// Bitmask-based TCP header flag match (`(packet_flags & mask) == (value & mask)`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct TcpFlags {
    /// Bits that are checked against `value`.
    pub mask: u8,
    /// Required values for bits set in `mask`.
    pub value: u8,
}

impl TcpFlags {
    /// FIN flag bit (`0x01`).
    pub const FIN: u8 = 0x01;
    /// SYN flag bit (`0x02`).
    pub const SYN: u8 = 0x02;
    /// RST flag bit (`0x04`).
    pub const RST: u8 = 0x04;
    /// PSH flag bit (`0x08`).
    pub const PSH: u8 = 0x08;
    /// ACK flag bit (`0x10`).
    pub const ACK: u8 = 0x10;
    /// URG flag bit (`0x20`).
    pub const URG: u8 = 0x20;
    /// ECE flag bit (`0x40`).
    pub const ECE: u8 = 0x40;
    /// CWR flag bit (`0x80`).
    pub const CWR: u8 = 0x80;

    /// Creates a new TCP flag matcher, normalizing `value` to `value & mask`.
    pub const fn new(mask: u8, value: u8) -> Self {
        Self {
            mask,
            value: value & mask,
        }
    }

    /// Creates a matcher requiring all bits in `bits` to be set.
    pub const fn require_all(bits: u8) -> Self {
        Self {
            mask: bits,
            value: bits,
        }
    }

    /// Returns `true` if no TCP flag bits are constrained.
    pub const fn is_unconstrained(self) -> bool {
        self.mask == 0
    }

    /// Evaluates whether a packet's raw TCP flags byte satisfies this matcher.
    pub const fn matches(self, packet_flags: u8) -> bool {
        (packet_flags & self.mask) == (self.value & self.mask)
    }
}

/// Inclusive IPv4 TTL / IPv6 Hop-Limit match condition (`start..=end`, optionally negated) (#8232).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TtlMatch {
    /// Inclusive lower TTL / hop-limit bound (`0..=255`).
    pub start: u8,
    /// Inclusive upper TTL / hop-limit bound (`0..=255`).
    pub end: u8,
    /// When `true`, matches packet TTL values outside `start..=end` (`ttl neq <v>`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub negated: bool,
}

impl TtlMatch {
    /// Matches an exact TTL / hop-limit value (`ttl eq <val>`).
    #[must_use]
    pub const fn eq(val: u8) -> Self {
        Self {
            start: val,
            end: val,
            negated: false,
        }
    }

    /// Matches any TTL / hop-limit except `val` (`ttl neq <val>`).
    #[must_use]
    pub const fn neq(val: u8) -> Self {
        Self {
            start: val,
            end: val,
            negated: true,
        }
    }

    /// Matches TTL / hop-limit strictly greater than `val` (`ttl gt <val>`).
    #[must_use]
    pub const fn gt(val: u8) -> Option<Self> {
        if val == u8::MAX {
            None
        } else {
            Some(Self {
                start: val + 1,
                end: u8::MAX,
                negated: false,
            })
        }
    }

    /// Matches TTL / hop-limit strictly less than `val` (`ttl lt <val>`).
    #[must_use]
    pub const fn lt(val: u8) -> Option<Self> {
        if val == 0 {
            None
        } else {
            Some(Self {
                start: 0,
                end: val - 1,
                negated: false,
            })
        }
    }

    /// Matches an inclusive TTL / hop-limit range (`ttl range <start> <end>`).
    #[must_use]
    pub const fn range(start: u8, end: u8) -> Option<Self> {
        if start > end {
            None
        } else {
            Some(Self {
                start,
                end,
                negated: false,
            })
        }
    }

    /// Evaluates whether `packet_ttl` satisfies this TTL / hop-limit condition.
    #[must_use]
    pub const fn matches(self, packet_ttl: u8) -> bool {
        let in_range = packet_ttl >= self.start && packet_ttl <= self.end;
        if self.negated { !in_range } else { in_range }
    }
}

/// Parses a standard `DiffServ` Code Point (DSCP) alias or numeric value (`0..=63`).
#[must_use]
pub fn parse_dscp_value(token: &str) -> Option<u8> {
    let lower = token.trim().to_ascii_lowercase();
    match lower.as_str() {
        "default" | "be" | "cs0" | "df" => Some(0),
        "cs1" => Some(8),
        "af11" => Some(10),
        "af12" => Some(12),
        "af13" => Some(14),
        "cs2" => Some(16),
        "af21" => Some(18),
        "af22" => Some(20),
        "af23" => Some(22),
        "cs3" => Some(24),
        "af31" => Some(26),
        "af32" => Some(28),
        "af33" => Some(30),
        "cs4" => Some(32),
        "af41" => Some(34),
        "af42" => Some(36),
        "af43" => Some(38),
        "cs5" => Some(40),
        "va" | "voice-admit" => Some(44),
        "ef" => Some(46),
        "cs6" | "nc1" => Some(48),
        "cs7" | "nc2" => Some(56),
        other => other.parse::<u8>().ok().filter(|&v| v <= 63),
    }
}

/// Formats a DSCP value (`0..=63`) using standard Cisco/EOS symbolic names (`0` -> `"default"`).
#[must_use]
pub fn format_dscp_value(val: u8) -> String {
    match val {
        0 => "default".to_string(),
        8 => "cs1".to_string(),
        10 => "af11".to_string(),
        12 => "af12".to_string(),
        14 => "af13".to_string(),
        16 => "cs2".to_string(),
        18 => "af21".to_string(),
        20 => "af22".to_string(),
        22 => "af23".to_string(),
        24 => "cs3".to_string(),
        26 => "af31".to_string(),
        28 => "af32".to_string(),
        30 => "af33".to_string(),
        32 => "cs4".to_string(),
        34 => "af41".to_string(),
        36 => "af42".to_string(),
        38 => "af43".to_string(),
        40 => "cs5".to_string(),
        44 => "va".to_string(),
        46 => "ef".to_string(),
        48 => "cs6".to_string(),
        56 => "cs7".to_string(),
        other => other.to_string(),
    }
}

/// Formats a DSCP value (`0..=63`) using standard Junos symbolic names (`0` -> `"be"`).
#[must_use]
pub fn format_junos_dscp_value(val: u8) -> String {
    if val == 0 {
        "be".to_string()
    } else {
        format_dscp_value(val)
    }
}

/// Ring 1 entity stored in a keyed map (`BTreeMap<K, V>` or `CatalogMap<V>`) whose
/// inner identifier (`name` / `id` / `vni`) can be auto-hydrated from the enclosing
/// map key during deserialization while rejecting explicit mismatches.
pub trait KeyedEntity<K> {
    /// Checks the entity's explicitly populated inner key against `expected`:
    /// - `None` when omitted (default empty string / zero),
    /// - `Some(Ok(()))` when present and equal to `expected`,
    /// - `Some(Err(actual))` when present and different from `expected`.
    fn check_entity_key(&self, expected: &K) -> Option<Result<(), String>>;
    /// Returns `true` when the entity has no explicit inner key set.
    fn is_entity_key_empty(&self) -> bool;
    /// Populates the entity's inner key from the enclosing map key.
    fn set_entity_key(&mut self, key: K);
}

/// Deserializes a `BTreeMap<K, V>` where each `V: KeyedEntity<K>` automatically
/// inherits its inner key from the map key when omitted, and returns a `serde`
/// error when an explicitly supplied inner key disagrees with the map key.
///
/// # Errors
///
/// Returns a deserialization error if the underlying map fails to deserialize
/// or if any entry specifies an inner key that differs from its map key.
pub fn deserialize_keyed_btree_map<'de, D, K, V>(
    deserializer: D,
) -> Result<std::collections::BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord + Clone + Eq + fmt::Display,
    V: Deserialize<'de> + KeyedEntity<K>,
{
    let raw = std::collections::BTreeMap::<K, V>::deserialize(deserializer)?;
    let mut out = std::collections::BTreeMap::new();
    for (key, mut val) in raw {
        match val.check_entity_key(&key) {
            Some(Err(inner)) => {
                return Err(serde::de::Error::custom(format!(
                    "map key '{key}' does not match inner key '{inner}'"
                )));
            }
            Some(Ok(())) => {}
            None => val.set_entity_key(key.clone()),
        }
        out.insert(key, val);
    }
    Ok(out)
}

/// Deserializes a [`crate::CatalogMap<V>`] where each `V: KeyedEntity<String>`
/// automatically inherits its inner `name` from the map key when omitted, and
/// returns a `serde` error when an explicitly supplied `name` disagrees with the
/// map key.
///
/// # Errors
///
/// Returns a deserialization error if the underlying map fails to deserialize
/// or if any entry specifies an inner key that differs from its map key.
pub fn deserialize_keyed_catalog_map<'de, D, V>(
    deserializer: D,
) -> Result<crate::CatalogMap<V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de> + KeyedEntity<String>,
{
    let raw = deserialize_keyed_btree_map::<D, String, V>(deserializer)?;
    let map = raw
        .into_iter()
        .map(|(k, v)| (std::sync::Arc::<str>::from(k), std::sync::Arc::new(v)))
        .collect();
    Ok(crate::CatalogMap::from_owned(map))
}

/// Helper to hydrate an entity's inner key in place if omitted/empty/zero.
pub(crate) fn hydrate_keyed_btree_map<K: Clone, V: KeyedEntity<K>>(
    map: &mut std::collections::BTreeMap<K, V>,
) {
    for (key, val) in map.iter_mut() {
        if val.is_entity_key_empty() {
            val.set_entity_key(key.clone());
        }
    }
}

/// Helper to hydrate string-keyed `CatalogMap` entries in place if omitted/empty.
pub(crate) fn hydrate_keyed_catalog_map<V: Clone + KeyedEntity<String>>(
    map: &mut crate::CatalogMap<V>,
) {
    let keys_to_fix: Vec<String> = map
        .iter()
        .filter(|(_, v)| v.is_entity_key_empty())
        .map(|(k, _)| k.to_string())
        .collect();
    for key in keys_to_fix {
        if let Some(existing) = map.get(&key) {
            let mut cloned = (**existing).clone();
            cloned.set_entity_key(key.clone());
            map.insert(key, std::sync::Arc::new(cloned));
        }
    }
}

/// Implements [`KeyedEntity<String>`] for structs with a `pub name: String` or
/// `pub name: SharedStr` field.
#[macro_export]
macro_rules! impl_keyed_entity_name {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl $crate::primitives::KeyedEntity<String> for $ty {
                fn check_entity_key(&self, expected: &String) -> Option<Result<(), String>> {
                    if self.name.is_empty() {
                        None
                    } else if self.name.as_str() == expected.as_str() {
                        Some(Ok(()))
                    } else {
                        Some(Err(self.name.to_string()))
                    }
                }

                fn is_entity_key_empty(&self) -> bool {
                    self.name.is_empty()
                }

                fn set_entity_key(&mut self, key: String) {
                    self.name = key.into();
                }
            }
        )+
    };
}

/// Implements [`KeyedEntity<$key_ty>`] for structs with a numeric identifier field (`id` or `vni`).
#[macro_export]
macro_rules! impl_keyed_entity_num {
    ($ty:ty, $field:ident, $key_ty:ty) => {
        impl $crate::primitives::KeyedEntity<$key_ty> for $ty {
            fn check_entity_key(&self, expected: &$key_ty) -> Option<Result<(), String>> {
                if self.$field == 0 {
                    None
                } else if self.$field == *expected {
                    Some(Ok(()))
                } else {
                    Some(Err(self.$field.to_string()))
                }
            }

            fn is_entity_key_empty(&self) -> bool {
                self.$field == 0
            }

            fn set_entity_key(&mut self, key: $key_ty) {
                self.$field = key;
            }
        }
    };
}
