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

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::bdd::{BddArena, BddId, BddLimitError, BddVar};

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
/// Total number of BDD variables reserved for packet headers.
pub const HEADER_VAR_COUNT: u16 = 321;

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

/// Canonical IPv4 CIDR prefix with host bits masked to zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Prefix {
    addr: Ipv4Addr,
    prefix_len: u8,
}

impl Ipv4Prefix {
    /// Constructs a canonical IPv4 prefix, masking host bits to zero.
    ///
    /// # Errors
    /// Returns [`HeaderError::InvalidPrefixLength`] if `prefix_len > 32`.
    pub const fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, HeaderError> {
        if prefix_len > 32 {
            return Err(HeaderError::InvalidPrefixLength {
                prefix_len,
                max: 32,
            });
        }
        let masked = addr.to_bits() & ipv4_mask(prefix_len);
        Ok(Self {
            addr: Ipv4Addr::from_bits(masked),
            prefix_len,
        })
    }

    /// Returns the masked network address.
    pub const fn addr(self) -> Ipv4Addr {
        self.addr
    }

    /// Returns the prefix length in bits (`0..=32`).
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` if `ip` belongs to this prefix.
    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        (ip.to_bits() & ipv4_mask(self.prefix_len)) == self.addr.to_bits()
    }
}

/// Canonical IPv6 CIDR prefix with host bits masked to zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6Prefix {
    addr: Ipv6Addr,
    prefix_len: u8,
}

impl Ipv6Prefix {
    /// Constructs a canonical IPv6 prefix, masking host bits to zero.
    ///
    /// # Errors
    /// Returns [`HeaderError::InvalidPrefixLength`] if `prefix_len > 128`.
    pub const fn new(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, HeaderError> {
        if prefix_len > 128 {
            return Err(HeaderError::InvalidPrefixLength {
                prefix_len,
                max: 128,
            });
        }
        let masked = addr.to_bits() & ipv6_mask(prefix_len);
        Ok(Self {
            addr: Ipv6Addr::from_bits(masked),
            prefix_len,
        })
    }

    /// Returns the masked network address.
    pub const fn addr(self) -> Ipv6Addr {
        self.addr
    }

    /// Returns the prefix length in bits (`0..=128`).
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` if `ip` belongs to this prefix.
    pub const fn contains(self, ip: Ipv6Addr) -> bool {
        (ip.to_bits() & ipv6_mask(self.prefix_len)) == self.addr.to_bits()
    }
}

/// Family-tagged IP CIDR prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
        var_range_8(VAR_IP_PROTOCOL_BASE)
    }

    /// Returns the 16 BDD variables for `src_port` (MSB-first).
    pub const fn src_port_vars() -> [BddVar; 16] {
        var_range_16(VAR_SRC_PORT_BASE)
    }

    /// Returns the 16 BDD variables for `dst_port` (MSB-first).
    pub const fn dst_port_vars() -> [BddVar; 16] {
        var_range_16(VAR_DST_PORT_BASE)
    }

    /// Returns the 8 BDD variables for `icmp_type` (MSB-first).
    pub const fn icmp_type_vars() -> [BddVar; 8] {
        var_range_8(VAR_ICMP_TYPE_BASE)
    }

    /// Returns the 8 BDD variables for `icmp_code` (MSB-first).
    pub const fn icmp_code_vars() -> [BddVar; 8] {
        var_range_8(VAR_ICMP_CODE_BASE)
    }

    /// Returns the 8 BDD variables for `tcp_flags` (MSB-first).
    pub const fn tcp_flags_vars() -> [BddVar; 8] {
        var_range_8(VAR_TCP_FLAGS_BASE)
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
        encode_ipv4_prefix(arena, prefix, Self::src_ip_var)
    }

    /// Encodes a destination IPv4 CIDR prefix predicate (including `ip_version == IPv4`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_dst_ipv4_prefix(
        arena: &mut BddArena,
        prefix: Ipv4Prefix,
    ) -> Result<BddId, BddLimitError> {
        encode_ipv4_prefix(arena, prefix, Self::dst_ip_var)
    }

    /// Encodes a source IPv6 CIDR prefix predicate (including `ip_version == IPv6`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_src_ipv6_prefix(
        arena: &mut BddArena,
        prefix: Ipv6Prefix,
    ) -> Result<BddId, BddLimitError> {
        encode_ipv6_prefix(arena, prefix, Self::src_ip_var)
    }

    /// Encodes a destination IPv6 CIDR prefix predicate (including `ip_version == IPv6`).
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_dst_ipv6_prefix(
        arena: &mut BddArena,
        prefix: Ipv6Prefix,
    ) -> Result<BddId, BddLimitError> {
        encode_ipv6_prefix(arena, prefix, Self::dst_ip_var)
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
        encode_u8_eq(arena, &Self::ip_protocol_vars(), protocol)
    }

    /// Encodes an inclusive source L4 port range predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_src_port_range(
        arena: &mut BddArena,
        range: PortRange,
    ) -> Result<BddId, BddLimitError> {
        encode_u16_range(arena, &Self::src_port_vars(), range)
    }

    /// Encodes an inclusive destination L4 port range predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_dst_port_range(
        arena: &mut BddArena,
        range: PortRange,
    ) -> Result<BddId, BddLimitError> {
        encode_u16_range(arena, &Self::dst_port_vars(), range)
    }

    /// Encodes an exact `ICMP`/`ICMPv6` type predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_icmp_type(arena: &mut BddArena, icmp_type: u8) -> Result<BddId, BddLimitError> {
        encode_u8_eq(arena, &Self::icmp_type_vars(), icmp_type)
    }

    /// Encodes an exact `ICMP`/`ICMPv6` code predicate.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if the arena node limit is exceeded.
    pub fn encode_icmp_code(arena: &mut BddArena, icmp_code: u8) -> Result<BddId, BddLimitError> {
        encode_u8_eq(arena, &Self::icmp_code_vars(), icmp_code)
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

    /// Evaluates a header-space BDD against a concrete [`Flow`].
    ///
    /// Returns `false` if `flow.src_ip` and `flow.dst_ip` have mismatched address families.
    pub fn eval_flow(arena: &BddArena, bdd: BddId, flow: Flow) -> bool {
        if flow.src_ip.is_ipv6() != flow.dst_ip.is_ipv6() {
            return false;
        }
        arena.eval(bdd, |var| flow_bit(flow, var))
    }

    /// Extracts one concrete [`Flow`] witness satisfying `bdd`, or `None` if `bdd` is `FALSE`.
    pub fn sat_flow(arena: &BddArena, bdd: BddId) -> Option<Flow> {
        let assignment = arena.sat_one(bdd)?;
        Some(decode_assignment(&assignment))
    }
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

const fn var_range_8(base: BddVar) -> [BddVar; 8] {
    [
        base,
        base + 1,
        base + 2,
        base + 3,
        base + 4,
        base + 5,
        base + 6,
        base + 7,
    ]
}

const fn var_range_16(base: BddVar) -> [BddVar; 16] {
    let mut vars = [0; 16];
    let mut i = 0u16;
    while i < 16 {
        vars[i as usize] = base + i;
        i += 1;
    }
    vars
}

fn encode_ipv4_prefix(
    arena: &mut BddArena,
    prefix: Ipv4Prefix,
    var_fn: impl Fn(u16) -> BddVar,
) -> Result<BddId, BddLimitError> {
    let bits = prefix.addr().to_bits();
    let mut acc = BddId::TRUE;
    for i in (0..u16::from(prefix.prefix_len())).rev() {
        let bit = ((bits >> (31 - i)) & 1) != 0;
        acc = arena.conj_var_above(var_fn(i), bit, acc)?;
    }
    arena.conj_var_above(VAR_IP_VERSION, false, acc)
}

fn encode_ipv6_prefix(
    arena: &mut BddArena,
    prefix: Ipv6Prefix,
    var_fn: impl Fn(u16) -> BddVar,
) -> Result<BddId, BddLimitError> {
    let bits = prefix.addr().to_bits();
    let mut acc = BddId::TRUE;
    for i in (0..u16::from(prefix.prefix_len())).rev() {
        let bit = ((bits >> (127 - i)) & 1) != 0;
        acc = arena.conj_var_above(var_fn(i), bit, acc)?;
    }
    arena.conj_var_above(VAR_IP_VERSION, true, acc)
}

fn encode_u8_eq(
    arena: &mut BddArena,
    vars: &[BddVar; 8],
    value: u8,
) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::TRUE;
    for (i, &var) in vars.iter().enumerate().rev() {
        let bit = ((value >> (7 - i)) & 1) != 0;
        acc = arena.conj_var_above(var, bit, acc)?;
    }
    Ok(acc)
}

fn encode_u16_eq(
    arena: &mut BddArena,
    vars: &[BddVar; 16],
    value: u16,
) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::TRUE;
    for (i, &var) in vars.iter().enumerate().rev() {
        let bit = ((value >> (15 - i)) & 1) != 0;
        acc = arena.conj_var_above(var, bit, acc)?;
    }
    Ok(acc)
}

fn encode_u16_ge(
    arena: &mut BddArena,
    vars: &[BddVar; 16],
    bound: u16,
) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::TRUE;
    for (i, &var) in vars.iter().enumerate().rev() {
        let bit = ((bound >> (15 - i)) & 1) != 0;
        let v = arena.var(var)?;
        acc = if bit {
            arena.and(v, acc)?
        } else {
            arena.or(v, acc)?
        };
    }
    Ok(acc)
}

fn encode_u16_le(
    arena: &mut BddArena,
    vars: &[BddVar; 16],
    bound: u16,
) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::TRUE;
    for (i, &var) in vars.iter().enumerate().rev() {
        let bit = ((bound >> (15 - i)) & 1) != 0;
        let not_v = arena.literal(var, false)?;
        acc = if bit {
            arena.or(not_v, acc)?
        } else {
            arena.and(not_v, acc)?
        };
    }
    Ok(acc)
}

fn encode_u16_range(
    arena: &mut BddArena,
    vars: &[BddVar; 16],
    range: PortRange,
) -> Result<BddId, BddLimitError> {
    if range.start() == 0 && range.end() == u16::MAX {
        return Ok(BddId::TRUE);
    }
    if range.start() == range.end() {
        return encode_u16_eq(arena, vars, range.start());
    }
    let ge = encode_u16_ge(arena, vars, range.start())?;
    let le = encode_u16_le(arena, vars, range.end())?;
    arena.and(ge, le)
}

const fn flow_bit(flow: Flow, var: BddVar) -> bool {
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
    if var < HEADER_VAR_COUNT {
        let bit_idx = var - VAR_TCP_FLAGS_BASE;
        return ((flow.tcp_flags.bits() >> (7 - bit_idx)) & 1) != 0;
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

fn decode_assignment(assignment: &[(BddVar, bool)]) -> Flow {
    let mut ip_version: Option<bool> = None;
    let mut has_high_ip_bit = false;
    let mut src_ip_bits = 0u128;
    let mut dst_ip_bits = 0u128;
    let mut ip_protocol = 0u8;
    let mut src_port = 0u16;
    let mut dst_port = 0u16;
    let mut icmp_type = 0u8;
    let mut icmp_code = 0u8;
    let mut tcp_flags = 0u8;

    for &(var, value) in assignment {
        if var == VAR_IP_VERSION {
            ip_version = Some(value);
            continue;
        }
        if !value {
            continue;
        }
        if var < VAR_IP_PROTOCOL_BASE {
            let bit_idx = var - VAR_DST_IP_BASE;
            if bit_idx >= 32 {
                has_high_ip_bit = true;
            }
            dst_ip_bits |= 1u128 << (127 - bit_idx);
        } else if var < VAR_DST_PORT_BASE {
            ip_protocol |= 1u8 << (7 - (var - VAR_IP_PROTOCOL_BASE));
        } else if var < VAR_SRC_IP_BASE {
            dst_port |= 1u16 << (15 - (var - VAR_DST_PORT_BASE));
        } else if var < VAR_SRC_PORT_BASE {
            let bit_idx = var - VAR_SRC_IP_BASE;
            if bit_idx >= 32 {
                has_high_ip_bit = true;
            }
            src_ip_bits |= 1u128 << (127 - bit_idx);
        } else if var < VAR_ICMP_TYPE_BASE {
            src_port |= 1u16 << (15 - (var - VAR_SRC_PORT_BASE));
        } else if var < VAR_ICMP_CODE_BASE {
            icmp_type |= 1u8 << (7 - (var - VAR_ICMP_TYPE_BASE));
        } else if var < VAR_TCP_FLAGS_BASE {
            icmp_code |= 1u8 << (7 - (var - VAR_ICMP_CODE_BASE));
        } else if var < HEADER_VAR_COUNT {
            tcp_flags |= 1u8 << (7 - (var - VAR_TCP_FLAGS_BASE));
        }
    }

    let is_v6 = ip_version.unwrap_or(has_high_ip_bit);
    let (src_ip, dst_ip) = if is_v6 {
        (
            IpAddr::V6(Ipv6Addr::from_bits(src_ip_bits)),
            IpAddr::V6(Ipv6Addr::from_bits(dst_ip_bits)),
        )
    } else {
        let src_v4 = u32::try_from(src_ip_bits >> 96).unwrap_or(0);
        let dst_v4 = u32::try_from(dst_ip_bits >> 96).unwrap_or(0);
        (
            IpAddr::V4(Ipv4Addr::from_bits(src_v4)),
            IpAddr::V4(Ipv4Addr::from_bits(dst_v4)),
        )
    };

    Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code,
        tcp_flags: TcpFlags::from_bits(tcp_flags),
    }
}
