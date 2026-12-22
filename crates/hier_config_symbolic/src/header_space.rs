//! Packet header bit-vector encoding over [`BddArena`] and concrete [`Flow`] witness decoding.
//!
//! Variable ordering is field-contiguous to optimize FIB partitioning, ACL
//! compilation, and symbolic SNAT/DNAT existential quantification:
//!
//! 1. **IP version** (`0`): discriminates IPv4 (`false`) from IPv6 (`true`) at the root.
//! 2. **Destination IP** (`1..=128`): 128 contiguous bits, MSB-first (IPv4 uses `1..=32`).
//!    Placed directly below IP version so FIB LPM partitioning and SNAT quantification
//!    over `src_ip` never split destination prefix sub-DAGs.
//! 3. **IP protocol** (`129..=136`): 8 bits, MSB-first.
//! 4. **Destination L4 port** (`137..=152`): 16 bits, MSB-first.
//! 5. **Source IP** (`153..=280`): 128 contiguous bits, MSB-first (IPv4 uses `153..=184`).
//! 6. **Source L4 port** (`281..=296`): 16 bits, MSB-first.
//! 7. **ICMP type** (`297..=304`): 8 bits, MSB-first.
//! 8. **ICMP code** (`305..=312`): 8 bits, MSB-first.
//! 9. **TCP flags** (`313..=320`): 8 bits, MSB-first (`CWR..FIN`).
//! 10. **DSCP** (`321..=326`): 6 bits, MSB-first (`0..=63`).
//! 11. **TTL / Hop-limit** (`327..=334`): 8 bits, MSB-first (`0..=255`).
//! 12. **Tracked session state** (`335`): 1 bit (`false` = untracked, `true` = tracked).

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::TtlMatch;
use serde::{Deserialize, Serialize};

use crate::bdd::{BddArena, BddId, BddLimitError, BddVar};
use crate::ip_family::{IpFamily, Ipv4, Ipv6};

/// Default IPv4/IPv6 initial packet TTL / hop-limit when [`PacketMeta::ttl`] is `None`.
pub const DEFAULT_PACKET_TTL: u8 = 64;

/// Per-packet kernel metadata carried alongside a concrete [`Flow`] during
/// Linux and extended ACL/QoS dataplane evaluation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PacketMeta {
    /// Netfilter / `skbedit` firewall mark (`skb->mark`, reset to `0` at each device hop).
    pub fwmark: u32,
    /// 6-bit IP DSCP value (`0..=63`, preserved across L3 hops unless rewritten).
    pub dscp: u8,
    /// Optional explicit IPv4 TTL / IPv6 hop-limit (`None` defaults to [`DEFAULT_PACKET_TTL`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u8>,
    /// Whether the packet matches an established / tracked conntrack or firewall session (`#8232`).
    #[serde(default)]
    pub tracked: bool,
    /// Optional explicit L3 packet length in bytes (`None` defaults to `64` bytes for PBR length checks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_length: Option<u16>,
    /// Original pre-DNAT flow at the current hop, used by `pre_nat_zone_policy` firewalls (e.g. PAN-OS).
    #[doc(hidden)]
    #[serde(skip)]
    pub pre_dnat_flow: Option<Flow>,
}

impl PacketMeta {
    /// Creates [`PacketMeta`] with the given DSCP and zero `fwmark`.
    #[must_use]
    pub const fn with_dscp(dscp: u8) -> Self {
        Self {
            fwmark: 0,
            dscp: dscp & 0x3f,
            ttl: None,
            tracked: false,
            packet_length: None,
            pre_dnat_flow: None,
        }
    }

    /// Returns a copy of `self` with an explicit L3 packet length in bytes.
    #[must_use]
    pub const fn with_packet_length(mut self, len: u16) -> Self {
        self.packet_length = Some(len);
        self
    }

    /// Returns a copy of `self` with an explicit TTL / hop-limit.
    #[must_use]
    pub const fn with_ttl(mut self, ttl: u8) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// Returns a copy of `self` with `tracked` session state set.
    #[must_use]
    pub const fn with_tracked(mut self, tracked: bool) -> Self {
        self.tracked = tracked;
        self
    }

    /// Returns the effective TTL / hop-limit (`self.ttl.unwrap_or(DEFAULT_PACKET_TTL)`).
    #[must_use]
    pub const fn effective_ttl(self) -> u8 {
        match self.ttl {
            Some(ttl) => ttl,
            None => DEFAULT_PACKET_TTL,
        }
    }
}

/// Variable index for IP version (`false` = IPv4, `true` = IPv6).
pub const VAR_IP_VERSION: BddVar = 0;
/// Starting variable index for the 128 contiguous destination IP bits.
pub const VAR_DST_IP_BASE: BddVar = 1;
/// Starting variable index for the 8-bit IP protocol field.
pub const VAR_IP_PROTOCOL_BASE: BddVar = 129;
/// Starting variable index for the 16-bit destination L4 port field.
pub const VAR_DST_PORT_BASE: BddVar = 137;
/// Starting variable index for the 128 contiguous source IP bits.
pub const VAR_SRC_IP_BASE: BddVar = 153;
/// Starting variable index for the 16-bit source L4 port field.
pub const VAR_SRC_PORT_BASE: BddVar = 281;
/// Legacy alias pointing to [`VAR_DST_IP_BASE`].
pub const VAR_IP_BASE: BddVar = VAR_DST_IP_BASE;
/// Legacy alias pointing to [`VAR_DST_PORT_BASE`].
pub const VAR_PORT_BASE: BddVar = VAR_DST_PORT_BASE;
/// Starting variable index for the 8-bit ICMP type field.
pub const VAR_ICMP_TYPE_BASE: BddVar = 297;
/// Starting variable index for the 8-bit ICMP code field.
pub const VAR_ICMP_CODE_BASE: BddVar = 305;
/// Starting variable index for the 8-bit TCP flags field.
pub const VAR_TCP_FLAGS_BASE: BddVar = 313;
/// Starting variable index for the 6-bit IP DSCP field (`321..=326`).
pub const VAR_DSCP_BASE: BddVar = 321;
/// Starting variable index for the 8-bit IPv4 TTL / IPv6 hop-limit field (`327..=334`).
pub const VAR_TTL_BASE: BddVar = 327;
/// Variable index for the 1-bit stateful session `tracked` predicate (`335`).
pub const VAR_TRACKED: BddVar = 335;
/// Total number of BDD variables reserved for packet headers.
pub const HEADER_VAR_COUNT: u16 = 336;

/// Validation error for packet header constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// Prefix length exceeded the address family width (32 for IPv4, 128 for IPv6).
    InvalidPrefixLength {
        /// Supplied prefix length.
        prefix_len: u8,
        /// Maximum valid prefix length for the address family.
        max: u8,
    },
    /// Port range had `start > end`.
    InvalidPortRange {
        /// Supplied range start.
        start: u16,
        /// Supplied range end.
        end: u16,
    },
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidPrefixLength { prefix_len, max } => {
                write!(f, "invalid prefix length /{prefix_len} (max /{max})")
            }
            Self::InvalidPortRange { start, end } => {
                write!(f, "invalid port range {start}..={end} (start > end)")
            }
        }
    }
}

impl Error for HeaderError {}

/// Validation error returned when registering dynamic extension fields on a
/// [`SymbolicHeaderSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    /// Extension field name was empty or whitespace-only.
    EmptyName,
    /// A field with the same name is already registered in this schema.
    DuplicateField(String),
    /// Requested bit width was `0` or exceeded `128`.
    InvalidBitWidth(u8),
    /// Adding this field would overflow the 16-bit [`BddVar`] index space.
    BddVarOverflow {
        /// Requested bit width.
        requested: u8,
        /// Remaining [`BddVar`] slots available.
        available: u16,
    },
    /// Adding this field would overflow the 8-bit FDD field level space (`0..=255`).
    FddLevelOverflow,
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => write!(f, "extension field name must not be empty"),
            Self::DuplicateField(name) => write!(f, "duplicate header field name '{name}'"),
            Self::InvalidBitWidth(w) => {
                write!(f, "invalid header field bit width {w} (must be 1..=128)")
            }
            Self::BddVarOverflow {
                requested,
                available,
            } => write!(
                f,
                "BDD variable index overflow: requested {requested} bits, only {available} left"
            ),
            Self::FddLevelOverflow => write!(f, "FDD field level overflow (max 255 levels)"),
        }
    }
}

impl Error for SchemaError {}

/// Unified descriptor mapping a single packet header field to both its contiguous
/// [`BddArena`] bit slice and its [`crate::fdd::FddArena`] interval level.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FieldDescriptor {
    /// Canonical field name (e.g. `"dst_ip"`, `"dscp"`, `"SgtGbpTag"`, `"EtherType"`).
    pub name: String,
    /// Starting MSB-first [`BddVar`] offset in [`BddArena`].
    pub bdd_base: BddVar,
    /// Field width in bits (`1..=128`).
    pub bit_width: u8,
    /// Ordered decision level in [`crate::fdd::FddArena`].
    pub fdd_level: u8,
    /// `true` for fixed compile-time core 5-tuple fields (`0..321`), `false` for extension fields.
    pub is_core: bool,
}

impl FieldDescriptor {
    /// Inclusive upper bound of this field's unsigned integer domain (`2^bit_width - 1`).
    #[inline]
    #[must_use]
    pub const fn max_value(&self) -> u128 {
        if self.bit_width >= 128 {
            u128::MAX
        } else {
            (1u128 << self.bit_width) - 1
        }
    }

    /// Returns the contiguous MSB-first [`BddVar`] indices assigned to this field.
    #[must_use]
    pub fn bdd_vars(&self) -> Vec<BddVar> {
        (0..u16::from(self.bit_width))
            .map(|i| self.bdd_base + i)
            .collect()
    }
}

/// Unified header schema registry shared by [`HeaderSpace`] (Layer 1 ROBDD) and
/// [`crate::fdd::FddArena`] (Layer 3 FDD).
///
/// Core 5-tuple fields stay pinned at fixed compile-time BDD offsets (`0..321`),
/// built-in metadata extensions (`dscp`, `ttl`, `tracked`) occupy `321..336`
/// (FDD levels `8..=10`), and additional protocol/segmentation fields (e.g. 16-bit
/// `SgtGbpTag`, `MssSegment`, `EtherType`, 8-bit `OtFuncCode`) can be registered
/// dynamically via [`Self::register_extension_field`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolicHeaderSchema {
    fields: Vec<FieldDescriptor>,
    next_bdd_var: u16,
    next_fdd_level: u8,
}

impl Default for SymbolicHeaderSchema {
    fn default() -> Self {
        Self::standard()
    }
}

impl SymbolicHeaderSchema {
    /// Constructs the standard schema with all 9 fixed core 5-tuple fields (`0..321`)
    /// plus built-in metadata extension fields (`dscp`, `ttl`, `tracked` at `321..336`).
    #[must_use]
    pub fn standard() -> Self {
        let mk = |name: &str, bdd_base: BddVar, bit_width: u8, fdd_level: u8, is_core: bool| {
            FieldDescriptor {
                name: name.to_owned(),
                bdd_base,
                bit_width,
                fdd_level,
                is_core,
            }
        };
        Self {
            fields: vec![
                mk("ip_version", VAR_IP_VERSION, 1, 0, true),
                mk("dst_ip", VAR_DST_IP_BASE, 128, 1, true),
                mk("ip_protocol", VAR_IP_PROTOCOL_BASE, 8, 2, true),
                mk("dst_port", VAR_DST_PORT_BASE, 16, 3, true),
                mk("src_ip", VAR_SRC_IP_BASE, 128, 4, true),
                mk("src_port", VAR_SRC_PORT_BASE, 16, 5, true),
                mk("icmp_type", VAR_ICMP_TYPE_BASE, 8, 6, true),
                mk("icmp_code", VAR_ICMP_CODE_BASE, 8, 6, true),
                mk("tcp_flags", VAR_TCP_FLAGS_BASE, 8, 7, true),
                mk("dscp", VAR_DSCP_BASE, 6, 8, false),
                mk("ttl", VAR_TTL_BASE, 8, 9, false),
                mk("tracked", VAR_TRACKED, 1, 10, false),
            ],
            next_bdd_var: HEADER_VAR_COUNT,
            next_fdd_level: 11,
        }
    }

    /// Registers a new dynamic extension field (e.g. `"SgtGbpTag"` / `16`, `"EtherType"` / `16`,
    /// `"MssSegment"` / `16`, `"OtFuncCode"` / `8`), assigning contiguous BDD variables and the
    /// next available FDD level automatically.
    ///
    /// # Errors
    /// Returns [`SchemaError`] if `name` is empty or duplicate, `bit_width` is outside `1..=128`,
    /// or variable/level capacity would overflow.
    pub fn register_extension_field(
        &mut self,
        name: impl Into<String>,
        bit_width: u8,
    ) -> Result<FieldDescriptor, SchemaError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(SchemaError::EmptyName);
        }
        if bit_width == 0 || bit_width > 128 {
            return Err(SchemaError::InvalidBitWidth(bit_width));
        }
        if self.fields.iter().any(|f| f.name == name) {
            return Err(SchemaError::DuplicateField(name));
        }
        let available = u16::MAX - self.next_bdd_var;
        if u16::from(bit_width) > available {
            return Err(SchemaError::BddVarOverflow {
                requested: bit_width,
                available,
            });
        }
        if self.next_fdd_level == u8::MAX {
            return Err(SchemaError::FddLevelOverflow);
        }
        let desc = FieldDescriptor {
            name,
            bdd_base: self.next_bdd_var,
            bit_width,
            fdd_level: self.next_fdd_level,
            is_core: false,
        };
        self.next_bdd_var += u16::from(bit_width);
        self.next_fdd_level += 1;
        self.fields.push(desc.clone());
        Ok(desc)
    }

    /// Looks up a registered field descriptor by name.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&FieldDescriptor> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// Looks up a registered field descriptor by FDD level.
    #[must_use]
    pub fn field_by_fdd_level(&self, level: u8) -> Option<&FieldDescriptor> {
        self.fields.iter().find(|f| f.fdd_level == level)
    }

    /// Returns all registered field descriptors in registration order.
    #[must_use]
    pub fn fields(&self) -> &[FieldDescriptor] {
        &self.fields
    }

    /// Returns the total number of allocated BDD variables across core + extension fields.
    #[inline]
    #[must_use]
    pub const fn total_bdd_vars(&self) -> u16 {
        self.next_bdd_var
    }

    /// Returns the total number of allocated FDD levels across core + extension fields.
    #[inline]
    #[must_use]
    pub const fn total_fdd_levels(&self) -> u8 {
        self.next_fdd_level
    }
}

macro_rules! define_ip_prefix {
    ($name:ident, $addr:ty, $max:literal, $mask_fn:ident, $doc:literal, $new_doc:literal, $len_doc:literal) => {
        #[doc = $doc]
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        pub struct $name {
            addr: $addr,
            prefix_len: u8,
        }

        impl $name {
            #[doc = $new_doc]
            ///
            /// # Errors
            /// Returns [`HeaderError::InvalidPrefixLength`] if `prefix_len` exceeds the family width.
            pub const fn new(addr: $addr, prefix_len: u8) -> Result<Self, HeaderError> {
                if prefix_len > $max {
                    return Err(HeaderError::InvalidPrefixLength {
                        prefix_len,
                        max: $max,
                    });
                }
                let masked = addr.to_bits() & $mask_fn(prefix_len);
                Ok(Self {
                    addr: <$addr>::from_bits(masked),
                    prefix_len,
                })
            }

            /// Returns the masked network address.
            pub const fn addr(self) -> $addr {
                self.addr
            }

            #[doc = $len_doc]
            pub const fn prefix_len(self) -> u8 {
                self.prefix_len
            }

            /// Returns `true` if `ip` belongs to this prefix.
            pub const fn contains(self, ip: $addr) -> bool {
                (ip.to_bits() & $mask_fn(self.prefix_len)) == self.addr.to_bits()
            }
        }
    };
}

define_ip_prefix!(
    Ipv4Prefix,
    Ipv4Addr,
    32,
    ipv4_mask,
    "Canonical IPv4 CIDR prefix with host bits masked to zero.",
    "Constructs a canonical IPv4 prefix, masking host bits to zero.",
    "Returns the prefix length in bits (`0..=32`)."
);

define_ip_prefix!(
    Ipv6Prefix,
    Ipv6Addr,
    128,
    ipv6_mask,
    "Canonical IPv6 CIDR prefix with host bits masked to zero.",
    "Constructs a canonical IPv6 prefix, masking host bits to zero.",
    "Returns the prefix length in bits (`0..=128`)."
);

/// Family-tagged IP CIDR prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IpPrefix {
    /// IPv4 CIDR prefix.
    V4(Ipv4Prefix),
    /// IPv6 CIDR prefix.
    V6(Ipv6Prefix),
}

impl IpPrefix {
    /// Returns `true` if `ip` has the same address family and belongs to this prefix.
    pub const fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(prefix), IpAddr::V4(addr)) => prefix.contains(addr),
            (Self::V6(prefix), IpAddr::V6(addr)) => prefix.contains(addr),
            _ => false,
        }
    }
}

/// Inclusive L4 port range `[start, end]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    /// Full 16-bit port range `0..=65535`.
    pub const ANY: Self = Self {
        start: 0,
        end: u16::MAX,
    };

    /// Constructs an inclusive port range `[start, end]`.
    ///
    /// # Errors
    /// Returns [`HeaderError::InvalidPortRange`] if `start > end`.
    pub const fn new(start: u16, end: u16) -> Result<Self, HeaderError> {
        if start > end {
            return Err(HeaderError::InvalidPortRange { start, end });
        }
        Ok(Self { start, end })
    }

    /// Constructs a single-port range `[port, port]`.
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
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

    /// Returns `true` if `port` lies within `[start, end]`.
    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

/// 8-bit TCP header flags bitfield (`CWR..FIN`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct TcpFlags(u8);

impl TcpFlags {
    /// No TCP flags set.
    pub const NONE: Self = Self(0x00);
    /// FIN flag (`0x01`).
    pub const FIN: u8 = 0x01;
    /// SYN flag (`0x02`).
    pub const SYN: u8 = 0x02;
    /// RST flag (`0x04`).
    pub const RST: u8 = 0x04;
    /// PSH flag (`0x08`).
    pub const PSH: u8 = 0x08;
    /// ACK flag (`0x10`).
    pub const ACK: u8 = 0x10;
    /// URG flag (`0x20`).
    pub const URG: u8 = 0x20;
    /// ECE flag (`0x40`).
    pub const ECE: u8 = 0x40;
    /// CWR flag (`0x80`).
    pub const CWR: u8 = 0x80;

    /// Wraps a raw 8-bit TCP flags mask.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw 8-bit TCP flags value.
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// Masked TCP flags predicate: matches `flags` iff `(flags.bits() & mask) == (value & mask)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TcpFlagsMatch {
    mask: u8,
    value: u8,
}

impl TcpFlagsMatch {
    /// Matches any TCP flags byte (empty mask).
    pub const ANY: Self = Self { mask: 0, value: 0 };

    /// Constructs a masked TCP flags predicate.
    pub const fn new(mask: u8, value: u8) -> Self {
        Self {
            mask,
            value: value & mask,
        }
    }

    /// Matches an exact TCP flags byte.
    pub const fn exact(flags: TcpFlags) -> Self {
        Self {
            mask: u8::MAX,
            value: flags.bits(),
        }
    }

    /// Returns the bitmask of constrained TCP flags.
    pub const fn mask(self) -> u8 {
        self.mask
    }

    /// Returns the required values for the masked bits.
    pub const fn value(self) -> u8 {
        self.value
    }

    /// Returns `true` if `flags` satisfies this masked predicate.
    pub const fn matches(self, flags: TcpFlags) -> bool {
        (flags.bits() & self.mask) == self.value
    }
}

/// Concrete packet header witness decoded from or evaluated against a header-space BDD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Flow {
    /// Source IP address (IPv4 or IPv6).
    pub src_ip: IpAddr,
    /// Destination IP address (IPv4 or IPv6).
    pub dst_ip: IpAddr,
    /// IP protocol number (e.g. 1 = ICMP, 6 = TCP, 17 = UDP, 58 = `ICMPv6`).
    pub ip_protocol: u8,
    /// Source L4 port (TCP/UDP).
    pub src_port: u16,
    /// Destination L4 port (TCP/UDP).
    pub dst_port: u16,
    /// `ICMP`/`ICMPv6` message type.
    pub icmp_type: u8,
    /// `ICMP`/`ICMPv6` message code.
    pub icmp_code: u8,
    /// TCP header flags byte.
    pub tcp_flags: TcpFlags,
}

/// Concrete packet witness pairing a [`Flow`] header 5-tuple with its [`PacketMeta`]
/// (`dscp`, `ttl`, `tracked`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowWitness {
    /// Concrete L3/L4 packet header fields.
    pub flow: Flow,
    /// Concrete kernel/extended packet metadata (`dscp`, `ttl`, `tracked`).
    pub meta: PacketMeta,
}

impl FlowWitness {
    /// Constructs a [`FlowWitness`] from a concrete [`Flow`] and [`PacketMeta`].
    #[must_use]
    pub const fn new(flow: Flow, meta: PacketMeta) -> Self {
        Self { flow, meta }
    }

    /// Wraps a [`Flow`] with default [`PacketMeta`] (`dscp = 0`, `ttl = None` / effective `64`, `tracked = false`).
    #[must_use]
    pub const fn from_flow(flow: Flow) -> Self {
        Self {
            flow,
            meta: PacketMeta {
                fwmark: 0,
                dscp: 0,
                ttl: None,
                tracked: false,
                packet_length: None,
                pre_dnat_flow: None,
            },
        }
    }
}

impl From<Flow> for FlowWitness {
    fn from(flow: Flow) -> Self {
        Self::from_flow(flow)
    }
}

impl From<(Flow, PacketMeta)> for FlowWitness {
    fn from((flow, meta): (Flow, PacketMeta)) -> Self {
        Self { flow, meta }
    }
}

/// Stateless packet header encoder/decoder over [`BddArena`].
#[derive(Debug, Default, Clone, Copy)]
pub struct HeaderSpace;

impl HeaderSpace {
    /// Returns the BDD variable for bit `bit_idx` (`0..128`, MSB-first) of `src_ip`.
    pub const fn src_ip_var(bit_idx: u16) -> BddVar {
        VAR_SRC_IP_BASE + bit_idx
    }

    /// Returns the BDD variable for bit `bit_idx` (`0..128`, MSB-first) of `dst_ip`.
    pub const fn dst_ip_var(bit_idx: u16) -> BddVar {
        VAR_DST_IP_BASE + bit_idx
    }

    /// Returns the BDD variable for bit `bit_idx` (`0..16`, MSB-first) of `src_port`.
    pub const fn src_port_var(bit_idx: u16) -> BddVar {
        VAR_SRC_PORT_BASE + bit_idx
    }

    /// Returns the BDD variable for bit `bit_idx` (`0..16`, MSB-first) of `dst_port`.
    pub const fn dst_port_var(bit_idx: u16) -> BddVar {
        VAR_DST_PORT_BASE + bit_idx
    }

    /// Returns the 8 BDD variables for `ip_protocol` (MSB-first).
    pub const fn ip_protocol_vars() -> [BddVar; 8] {
        var_range(VAR_IP_PROTOCOL_BASE)
    }

    /// Returns the 16 BDD variables for `src_port` (MSB-first).
    pub const fn src_port_vars() -> [BddVar; 16] {
        var_range(VAR_SRC_PORT_BASE)
    }

    /// Returns the 16 BDD variables for `dst_port` (MSB-first).
    pub const fn dst_port_vars() -> [BddVar; 16] {
        var_range(VAR_DST_PORT_BASE)
    }

    /// Returns the 8 BDD variables for `icmp_type` (MSB-first).
    pub const fn icmp_type_vars() -> [BddVar; 8] {
        var_range(VAR_ICMP_TYPE_BASE)
    }

    /// Returns the 8 BDD variables for `icmp_code` (MSB-first).
    pub const fn icmp_code_vars() -> [BddVar; 8] {
        var_range(VAR_ICMP_CODE_BASE)
    }

    /// Returns the 8 BDD variables for `tcp_flags` (MSB-first).
    pub const fn tcp_flags_vars() -> [BddVar; 8] {
        var_range(VAR_TCP_FLAGS_BASE)
    }

    /// Returns the 6 BDD variables for `dscp` (MSB-first).
    pub const fn dscp_vars() -> [BddVar; 6] {
        var_range(VAR_DSCP_BASE)
    }

    /// Returns the 8 BDD variables for `ttl` / `hop-limit` (MSB-first).
    pub const fn ttl_vars() -> [BddVar; 8] {
        var_range(VAR_TTL_BASE)
    }

    /// Returns the BDD variable for `tracked` stateful session matching.
    pub const fn tracked_var() -> BddVar {
        VAR_TRACKED
    }

    /// Encodes the IPv4 address-family predicate (`ip_version == false`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_ipv4_only(arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        arena.literal(VAR_IP_VERSION, false)
    }

    /// Encodes the IPv6 address-family predicate (`ip_version == true`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_ipv6_only(arena: &mut BddArena) -> Result<BddId, BddLimitError> {
        arena.literal(VAR_IP_VERSION, true)
    }

    /// Encodes a source IPv4 CIDR prefix predicate (including `ip_version == IPv4`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_src_ipv4_prefix(
        arena: &mut BddArena,
        prefix: Ipv4Prefix,
    ) -> Result<BddId, BddLimitError> {
        encode_ip_prefix::<Ipv4>(arena, prefix, Self::src_ip_var)
    }

    /// Encodes a destination IPv4 CIDR prefix predicate (including `ip_version == IPv4`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_dst_ipv4_prefix(
        arena: &mut BddArena,
        prefix: Ipv4Prefix,
    ) -> Result<BddId, BddLimitError> {
        encode_ip_prefix::<Ipv4>(arena, prefix, Self::dst_ip_var)
    }

    /// Encodes a source IPv6 CIDR prefix predicate (including `ip_version == IPv6`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_src_ipv6_prefix(
        arena: &mut BddArena,
        prefix: Ipv6Prefix,
    ) -> Result<BddId, BddLimitError> {
        encode_ip_prefix::<Ipv6>(arena, prefix, Self::src_ip_var)
    }

    /// Encodes a destination IPv6 CIDR prefix predicate (including `ip_version == IPv6`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_dst_ipv6_prefix(
        arena: &mut BddArena,
        prefix: Ipv6Prefix,
    ) -> Result<BddId, BddLimitError> {
        encode_ip_prefix::<Ipv6>(arena, prefix, Self::dst_ip_var)
    }

    /// Encodes a family-tagged source IP prefix predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_src_prefix(
        arena: &mut BddArena,
        prefix: IpPrefix,
    ) -> Result<BddId, BddLimitError> {
        match prefix {
            IpPrefix::V4(v4) => Self::encode_src_ipv4_prefix(arena, v4),
            IpPrefix::V6(v6) => Self::encode_src_ipv6_prefix(arena, v6),
        }
    }

    /// Encodes a family-tagged destination IP prefix predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_dst_prefix(
        arena: &mut BddArena,
        prefix: IpPrefix,
    ) -> Result<BddId, BddLimitError> {
        match prefix {
            IpPrefix::V4(v4) => Self::encode_dst_ipv4_prefix(arena, v4),
            IpPrefix::V6(v6) => Self::encode_dst_ipv6_prefix(arena, v6),
        }
    }

    /// Encodes an exact IP protocol number predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_ip_protocol(arena: &mut BddArena, protocol: u8) -> Result<BddId, BddLimitError> {
        encode_uint_eq(arena, &Self::ip_protocol_vars(), u16::from(protocol))
    }

    /// Encodes an inclusive source L4 port range predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_src_port_range(
        arena: &mut BddArena,
        range: PortRange,
    ) -> Result<BddId, BddLimitError> {
        encode_uint_range(
            arena,
            &Self::src_port_vars(),
            range.start(),
            range.end(),
            u16::MAX,
        )
    }

    /// Encodes an inclusive destination L4 port range predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_dst_port_range(
        arena: &mut BddArena,
        range: PortRange,
    ) -> Result<BddId, BddLimitError> {
        encode_uint_range(
            arena,
            &Self::dst_port_vars(),
            range.start(),
            range.end(),
            u16::MAX,
        )
    }

    /// Encodes an exact `ICMP`/`ICMPv6` type predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_icmp_type(arena: &mut BddArena, icmp_type: u8) -> Result<BddId, BddLimitError> {
        encode_uint_eq(arena, &Self::icmp_type_vars(), u16::from(icmp_type))
    }

    /// Encodes an exact `ICMP`/`ICMPv6` code predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_icmp_code(arena: &mut BddArena, icmp_code: u8) -> Result<BddId, BddLimitError> {
        encode_uint_eq(arena, &Self::icmp_code_vars(), u16::from(icmp_code))
    }

    /// Encodes a masked TCP flags predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_tcp_flags(
        arena: &mut BddArena,
        flags_match: TcpFlagsMatch,
    ) -> Result<BddId, BddLimitError> {
        let vars = Self::tcp_flags_vars();
        let mut acc = BddId::TRUE;
        for (i, &var) in vars.iter().enumerate().rev() {
            let bit_mask = 1u8 << (7 - i);
            if (flags_match.mask() & bit_mask) != 0 {
                let expected = (flags_match.value() & bit_mask) != 0;
                acc = arena.conj_var_above(var, expected, acc)?;
            }
        }
        Ok(acc)
    }

    /// Encodes an exact 6-bit IP DSCP value (`0..=63`).
    ///
    /// Returns [`BddId::FALSE`] if `dscp > 63`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_dscp(arena: &mut BddArena, dscp: u8) -> Result<BddId, BddLimitError> {
        if dscp > 63 {
            return Ok(BddId::FALSE);
        }
        encode_uint_eq(arena, &Self::dscp_vars(), u16::from(dscp))
    }

    /// Encodes a [`TtlMatch`] range predicate (with optional negation) over `ttl_vars()`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_ttl_match(arena: &mut BddArena, ttl: TtlMatch) -> Result<BddId, BddLimitError> {
        if ttl.start > ttl.end {
            return Ok(if ttl.negated {
                BddId::TRUE
            } else {
                BddId::FALSE
            });
        }
        let in_range = encode_uint_range(
            arena,
            &Self::ttl_vars(),
            u16::from(ttl.start),
            u16::from(ttl.end),
            u16::from(u8::MAX),
        )?;
        Ok(if ttl.negated {
            in_range.negate()
        } else {
            in_range
        })
    }

    /// Encodes the 1-bit `tracked` session predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_tracked(arena: &mut BddArena, tracked: bool) -> Result<BddId, BddLimitError> {
        arena.literal(VAR_TRACKED, tracked)
    }

    /// Encodes an exact singleton [`Flow`] into a BDD.
    ///
    /// Returns [`BddId::FALSE`] if `flow.src_ip` and `flow.dst_ip` have mismatched
    /// address families.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_flow(arena: &mut BddArena, flow: Flow) -> Result<BddId, BddLimitError> {
        let (src_bdd, dst_bdd) = match (flow.src_ip, flow.dst_ip) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => (
                Self::encode_src_ipv4_prefix(
                    arena,
                    Ipv4Prefix {
                        addr: src,
                        prefix_len: 32,
                    },
                )?,
                Self::encode_dst_ipv4_prefix(
                    arena,
                    Ipv4Prefix {
                        addr: dst,
                        prefix_len: 32,
                    },
                )?,
            ),
            (IpAddr::V6(src), IpAddr::V6(dst)) => (
                Self::encode_src_ipv6_prefix(
                    arena,
                    Ipv6Prefix {
                        addr: src,
                        prefix_len: 128,
                    },
                )?,
                Self::encode_dst_ipv6_prefix(
                    arena,
                    Ipv6Prefix {
                        addr: dst,
                        prefix_len: 128,
                    },
                )?,
            ),
            _ => return Ok(BddId::FALSE),
        };
        let mut acc = arena.and(src_bdd, dst_bdd)?;
        let proto = Self::encode_ip_protocol(arena, flow.ip_protocol)?;
        acc = arena.and(acc, proto)?;
        let sport = Self::encode_src_port_range(arena, PortRange::single(flow.src_port))?;
        acc = arena.and(acc, sport)?;
        let dport = Self::encode_dst_port_range(arena, PortRange::single(flow.dst_port))?;
        acc = arena.and(acc, dport)?;
        let itype = Self::encode_icmp_type(arena, flow.icmp_type)?;
        acc = arena.and(acc, itype)?;
        let icode = Self::encode_icmp_code(arena, flow.icmp_code)?;
        acc = arena.and(acc, icode)?;
        let flags = Self::encode_tcp_flags(arena, TcpFlagsMatch::exact(flow.tcp_flags))?;
        arena.and(acc, flags)
    }

    /// Evaluates a header-space BDD against a concrete [`Flow`] (using default [`PacketMeta`]).
    ///
    /// Returns `false` if `flow.src_ip` and `flow.dst_ip` have mismatched address families.
    pub fn eval_flow(arena: &BddArena, bdd: BddId, flow: Flow) -> bool {
        Self::eval_flow_with_meta(arena, bdd, flow, PacketMeta::default())
    }

    /// Evaluates a header-space BDD against a concrete [`Flow`] and [`PacketMeta`].
    ///
    /// Returns `false` if `flow.src_ip` and `flow.dst_ip` have mismatched address families.
    pub fn eval_flow_with_meta(arena: &BddArena, bdd: BddId, flow: Flow, meta: PacketMeta) -> bool {
        if flow.src_ip.is_ipv6() != flow.dst_ip.is_ipv6() {
            return false;
        }
        arena.eval(bdd, |var| flow_bit_with_meta(flow, meta, var))
    }

    /// Extracts one concrete [`Flow`] witness satisfying `bdd`, or `None` if `bdd` is `FALSE`.
    pub fn sat_flow(arena: &BddArena, bdd: BddId) -> Option<Flow> {
        let assignment = arena.sat_one(bdd)?;
        Some(decode_assignment_with_meta(&assignment).0)
    }

    /// Extracts one concrete `(`[`Flow`]`, `[`PacketMeta`]`)` witness satisfying `bdd`,
    /// or `None` if `bdd` is `FALSE`.
    pub fn sat_flow_with_meta(arena: &BddArena, bdd: BddId) -> Option<(Flow, PacketMeta)> {
        let assignment = arena.sat_one(bdd)?;
        Some(decode_assignment_with_meta(&assignment))
    }

    /// Extracts one concrete [`FlowWitness`] (`Flow` + [`PacketMeta`]) satisfying `bdd`,
    /// or `None` if `bdd` is `FALSE`.
    pub fn sat_witness(arena: &BddArena, bdd: BddId) -> Option<FlowWitness> {
        let (flow, meta) = Self::sat_flow_with_meta(arena, bdd)?;
        Some(FlowWitness { flow, meta })
    }

    /// Encodes an exact equality predicate (`field == value`) for any [`FieldDescriptor`]
    /// registered in a [`SymbolicHeaderSchema`].
    ///
    /// Returns [`BddId::FALSE`] if `value > desc.max_value()`.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_descriptor_eq(
        arena: &mut BddArena,
        desc: &FieldDescriptor,
        value: u128,
    ) -> Result<BddId, BddLimitError> {
        if value > desc.max_value() {
            return Ok(BddId::FALSE);
        }
        let width = usize::from(desc.bit_width);
        let mut acc = BddId::TRUE;
        for i in (0..width).rev() {
            let bit = ((value >> (width - 1 - i)) & 1) != 0;
            #[allow(clippy::cast_possible_truncation)]
            let var = desc.bdd_base + i as u16;
            acc = arena.conj_var_above(var, bit, acc)?;
        }
        Ok(acc)
    }

    /// Encodes an inclusive unsigned range predicate (`start <= field <= end`) for any
    /// [`FieldDescriptor`] registered in a [`SymbolicHeaderSchema`].
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_descriptor_range(
        arena: &mut BddArena,
        desc: &FieldDescriptor,
        start: u128,
        end: u128,
    ) -> Result<BddId, BddLimitError> {
        let max_v = desc.max_value();
        if start > end || start > max_v {
            return Ok(BddId::FALSE);
        }
        let hi = end.min(max_v);
        if start == 0 && hi == max_v {
            return Ok(BddId::TRUE);
        }
        if start == hi {
            return Self::encode_descriptor_eq(arena, desc, start);
        }
        let width = usize::from(desc.bit_width);
        let ge = encode_u128_cmp::<true>(arena, desc.bdd_base, width, start)?;
        let le = encode_u128_cmp::<false>(arena, desc.bdd_base, width, hi)?;
        arena.and(ge, le)
    }

    /// Decodes the unsigned value assigned to `desc` in a satisfying BDD assignment
    /// returned by [`BddArena::sat_one`]. Unconstrained bits default to `0`.
    #[must_use]
    pub fn decode_descriptor_value(assignment: &[(BddVar, bool)], desc: &FieldDescriptor) -> u128 {
        let width = u16::from(desc.bit_width);
        let end = desc.bdd_base.saturating_add(width);
        let mut val = 0u128;
        for &(var, bit) in assignment {
            if bit && var >= desc.bdd_base && var < end {
                let offset = var - desc.bdd_base;
                val |= 1u128 << (width - 1 - offset);
            }
        }
        val
    }

    /// Evaluates a header-space BDD against `(flow, meta)` plus dynamic extension field values
    /// keyed by `(fdd_level, value)` according to `schema`.
    #[must_use]
    pub fn eval_with_extensions(
        arena: &BddArena,
        bdd: BddId,
        flow: Flow,
        meta: PacketMeta,
        schema: &SymbolicHeaderSchema,
        ext_values: &[(u8, u128)],
    ) -> bool {
        if flow.src_ip.is_ipv6() != flow.dst_ip.is_ipv6() {
            return false;
        }
        arena.eval(bdd, |var| {
            if var < HEADER_VAR_COUNT {
                return flow_bit_with_meta(flow, meta, var);
            }
            for desc in schema.fields() {
                if desc.is_core || desc.bdd_base < HEADER_VAR_COUNT {
                    continue;
                }
                let width = u16::from(desc.bit_width);
                if var >= desc.bdd_base && var < desc.bdd_base.saturating_add(width) {
                    let val = ext_values
                        .iter()
                        .find(|&&(lvl, _)| lvl == desc.fdd_level)
                        .map_or(0, |&(_, v)| v);
                    let bit_idx = var - desc.bdd_base;
                    return ((val >> (width - 1 - bit_idx)) & 1) != 0;
                }
            }
            false
        })
    }
}

fn encode_u128_cmp<const IS_GE: bool>(
    arena: &mut BddArena,
    base: BddVar,
    width: usize,
    bound: u128,
) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::TRUE;
    for i in (0..width).rev() {
        let bit = ((bound >> (width - 1 - i)) & 1) != 0;
        #[allow(clippy::cast_possible_truncation)]
        let var = base + i as u16;
        let lit = arena.literal(var, IS_GE)?;
        acc = if bit == IS_GE {
            arena.and(lit, acc)?
        } else {
            arena.or(lit, acc)?
        };
    }
    Ok(acc)
}

const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

const fn var_range<const N: usize>(base: BddVar) -> [BddVar; N] {
    let mut vars = [0; N];
    let mut i = 0;
    while i < N {
        #[allow(clippy::cast_possible_truncation)]
        {
            vars[i] = base + i as u16;
        }
        i += 1;
    }
    vars
}

#[inline]
fn encode_ip_prefix<F: IpFamily>(
    arena: &mut BddArena,
    prefix: F::Prefix,
    var_fn: impl Fn(u16) -> BddVar,
) -> Result<BddId, BddLimitError> {
    let bits = F::addr_to_bits(F::prefix_addr(prefix));
    let mut acc = BddId::TRUE;
    for i in (0..F::prefix_len(prefix)).rev() {
        let bit = F::bit_at(bits, i);
        acc = arena.conj_var_above(var_fn(u16::from(i)), bit, acc)?;
    }
    arena.conj_var_above(VAR_IP_VERSION, F::IS_V6, acc)
}

fn encode_uint_eq(
    arena: &mut BddArena,
    vars: &[BddVar],
    value: u16,
) -> Result<BddId, BddLimitError> {
    let top = vars.len() - 1;
    let mut acc = BddId::TRUE;
    for (i, &var) in vars.iter().enumerate().rev() {
        let bit = ((value >> (top - i)) & 1) != 0;
        acc = arena.conj_var_above(var, bit, acc)?;
    }
    Ok(acc)
}

fn encode_uint_cmp<const IS_GE: bool>(
    arena: &mut BddArena,
    vars: &[BddVar],
    bound: u16,
) -> Result<BddId, BddLimitError> {
    let top = vars.len() - 1;
    let mut acc = BddId::TRUE;
    for (i, &var) in vars.iter().enumerate().rev() {
        let bit = ((bound >> (top - i)) & 1) != 0;
        let lit = arena.literal(var, IS_GE)?;
        acc = if bit == IS_GE {
            arena.and(lit, acc)?
        } else {
            arena.or(lit, acc)?
        };
    }
    Ok(acc)
}

fn encode_uint_range(
    arena: &mut BddArena,
    vars: &[BddVar],
    start: u16,
    end: u16,
    max: u16,
) -> Result<BddId, BddLimitError> {
    if start == 0 && end == max {
        return Ok(BddId::TRUE);
    }
    if start == end {
        return encode_uint_eq(arena, vars, start);
    }
    let ge = encode_uint_cmp::<true>(arena, vars, start)?;
    let le = encode_uint_cmp::<false>(arena, vars, end)?;
    arena.and(ge, le)
}

const fn flow_bit_with_meta(flow: Flow, meta: PacketMeta, var: BddVar) -> bool {
    if var == VAR_IP_VERSION {
        return flow.src_ip.is_ipv6();
    }
    if var < VAR_IP_PROTOCOL_BASE {
        let bit_idx = var - VAR_DST_IP_BASE;
        return ip_addr_bit(flow.dst_ip, bit_idx);
    }
    if var < VAR_DST_PORT_BASE {
        let bit_idx = var - VAR_IP_PROTOCOL_BASE;
        return ((flow.ip_protocol >> (7 - bit_idx)) & 1) != 0;
    }
    if var < VAR_SRC_IP_BASE {
        let bit_idx = var - VAR_DST_PORT_BASE;
        return ((flow.dst_port >> (15 - bit_idx)) & 1) != 0;
    }
    if var < VAR_SRC_PORT_BASE {
        let bit_idx = var - VAR_SRC_IP_BASE;
        return ip_addr_bit(flow.src_ip, bit_idx);
    }
    if var < VAR_ICMP_TYPE_BASE {
        let bit_idx = var - VAR_SRC_PORT_BASE;
        return ((flow.src_port >> (15 - bit_idx)) & 1) != 0;
    }
    if var < VAR_ICMP_CODE_BASE {
        let bit_idx = var - VAR_ICMP_TYPE_BASE;
        return ((flow.icmp_type >> (7 - bit_idx)) & 1) != 0;
    }
    if var < VAR_TCP_FLAGS_BASE {
        let bit_idx = var - VAR_ICMP_CODE_BASE;
        return ((flow.icmp_code >> (7 - bit_idx)) & 1) != 0;
    }
    if var < VAR_DSCP_BASE {
        let bit_idx = var - VAR_TCP_FLAGS_BASE;
        return ((flow.tcp_flags.bits() >> (7 - bit_idx)) & 1) != 0;
    }
    if var < VAR_TTL_BASE {
        let bit_idx = var - VAR_DSCP_BASE;
        return (((meta.dscp & 0x3f) >> (5 - bit_idx)) & 1) != 0;
    }
    if var < VAR_TRACKED {
        let bit_idx = var - VAR_TTL_BASE;
        return ((meta.effective_ttl() >> (7 - bit_idx)) & 1) != 0;
    }
    if var == VAR_TRACKED {
        return meta.tracked;
    }
    false
}

const fn ip_addr_bit(ip: IpAddr, bit_idx: u16) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if bit_idx < 32 {
                ((v4.to_bits() >> (31 - bit_idx)) & 1) != 0
            } else {
                false
            }
        }
        IpAddr::V6(v6) => ((v6.to_bits() >> (127 - bit_idx)) & 1) != 0,
    }
}

#[derive(Default)]
struct DecodedHeaderBits {
    has_high_ip_bit: bool,
    src_ip_bits: u128,
    dst_ip_bits: u128,
    ip_protocol: u8,
    src_port: u16,
    dst_port: u16,
    icmp_type: u8,
    icmp_code: u8,
    tcp_flags: u8,
    dscp: u8,
    tracked: bool,
}

impl DecodedHeaderBits {
    const fn set_positive_var(&mut self, var: BddVar) {
        if var < VAR_IP_PROTOCOL_BASE {
            let bit_idx = var - VAR_DST_IP_BASE;
            if bit_idx >= 32 {
                self.has_high_ip_bit = true;
            }
            self.dst_ip_bits |= 1u128 << (127 - bit_idx);
        } else if var < VAR_DST_PORT_BASE {
            self.ip_protocol |= 1u8 << (7 - (var - VAR_IP_PROTOCOL_BASE));
        } else if var < VAR_SRC_IP_BASE {
            self.dst_port |= 1u16 << (15 - (var - VAR_DST_PORT_BASE));
        } else if var < VAR_SRC_PORT_BASE {
            let bit_idx = var - VAR_SRC_IP_BASE;
            if bit_idx >= 32 {
                self.has_high_ip_bit = true;
            }
            self.src_ip_bits |= 1u128 << (127 - bit_idx);
        } else if var < VAR_ICMP_TYPE_BASE {
            self.src_port |= 1u16 << (15 - (var - VAR_SRC_PORT_BASE));
        } else if var < VAR_ICMP_CODE_BASE {
            self.icmp_type |= 1u8 << (7 - (var - VAR_ICMP_TYPE_BASE));
        } else if var < VAR_TCP_FLAGS_BASE {
            self.icmp_code |= 1u8 << (7 - (var - VAR_ICMP_CODE_BASE));
        } else if var < VAR_DSCP_BASE {
            self.tcp_flags |= 1u8 << (7 - (var - VAR_TCP_FLAGS_BASE));
        } else if var < VAR_TTL_BASE {
            self.dscp |= 1u8 << (5 - (var - VAR_DSCP_BASE));
        } else if var == VAR_TRACKED {
            self.tracked = true;
        }
    }
}

fn decode_assignment_with_meta(assignment: &[(BddVar, bool)]) -> (Flow, PacketMeta) {
    let mut ip_version: Option<bool> = None;
    let mut bits = DecodedHeaderBits::default();
    let mut ttl_bits = 0u8;
    let mut ttl_mask = 0u8;

    for &(var, value) in assignment {
        if var == VAR_IP_VERSION {
            ip_version = Some(value);
        } else if (VAR_TTL_BASE..VAR_TRACKED).contains(&var) {
            let bit = 1u8 << (7 - (var - VAR_TTL_BASE));
            ttl_mask |= bit;
            if value {
                ttl_bits |= bit;
            }
        } else if value {
            bits.set_positive_var(var);
        }
    }

    // Default any unconstrained TTL bits to `DEFAULT_PACKET_TTL` (64) rather than 0,
    // so partial TTL constraints (e.g. `ttl neq 255` or `ttl lt 128`) decode to a
    // realistic non-zero witness TTL while remaining guaranteed to satisfy the BDD.
    let ttl = (ttl_mask != 0).then_some(ttl_bits | (DEFAULT_PACKET_TTL & !ttl_mask));

    let is_v6 = ip_version.unwrap_or(bits.has_high_ip_bit);
    let (src_ip, dst_ip) = if is_v6 {
        (
            IpAddr::V6(Ipv6Addr::from_bits(bits.src_ip_bits)),
            IpAddr::V6(Ipv6Addr::from_bits(bits.dst_ip_bits)),
        )
    } else {
        let src_v4 = u32::try_from(bits.src_ip_bits >> 96).unwrap_or(0);
        let dst_v4 = u32::try_from(bits.dst_ip_bits >> 96).unwrap_or(0);
        (
            IpAddr::V4(Ipv4Addr::from_bits(src_v4)),
            IpAddr::V4(Ipv4Addr::from_bits(dst_v4)),
        )
    };

    (
        Flow {
            src_ip,
            dst_ip,
            ip_protocol: bits.ip_protocol,
            src_port: bits.src_port,
            dst_port: bits.dst_port,
            icmp_type: bits.icmp_type,
            icmp_code: bits.icmp_code,
            tcp_flags: TcpFlags::from_bits(bits.tcp_flags),
        },
        PacketMeta {
            fwmark: 0,
            dscp: bits.dscp,
            ttl,
            tracked: bits.tracked,
            packet_length: None,
            pre_dnat_flow: None,
        },
    )
}
