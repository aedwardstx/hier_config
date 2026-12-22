#![allow(clippy::doc_markdown)]
//! Bit-exact RFC 9800 SRv6 `NEXT-C-SID` (uSID) carrier packing and SHIFT-AND-LOOKUP operations.
//!
//! For `F3216` (`block_len = 32`, `node_len = 16`):
//! - Bits `127..96` (32 bits): Locator Block (e.g., `fc00:0000`)
//! - Bits `95..80` (16 bits): Active uSID (`uN` / `uA` / `uDT4`)
//! - Bits `79..0` (80 bits): Argument (up to 5 remaining 16-bit uSIDs!)
//!
//! When a packet arrives at a router whose local `uN` matches bits `127..80`, `shift_usid_da()`
//! shifts bits `79..0` left by 16 bits into `95..16`, preserves the top 32-bit block, zero-fills
//! the bottom 16 bits, and returns the next IPv6 Destination Address.

use std::net::Ipv6Addr;

use hier_config_ir::{Ipv6Prefix, Srv6SidFormat};

/// Extracts the `block_len`-bit Locator Block prefix (masked in the top bits of a `u128`).
#[must_use]
pub const fn extract_block_bits(addr: Ipv6Addr, format: Srv6SidFormat) -> u128 {
    let (block_len, _, _) = format.bit_lengths();
    if block_len == 0 {
        return 0;
    }
    if block_len >= 128 {
        return u128::from_be_bytes(addr.octets());
    }
    let raw = u128::from_be_bytes(addr.octets());
    let mask = !0u128 << (128 - block_len);
    raw & mask
}

/// Extracts the active `node_len`-bit uSID integer from `addr` under `format`.
#[must_use]
pub fn extract_active_usid(addr: Ipv6Addr, format: Srv6SidFormat) -> u32 {
    let (block_len, node_len, _) = format.bit_lengths();
    if node_len == 0 || u16::from(block_len) + u16::from(node_len) > 128 {
        return 0;
    }
    let raw = u128::from_be_bytes(addr.octets());
    let shift = 128 - (block_len + node_len);
    let mask = (1u128 << node_len) - 1;
    u32::try_from((raw >> shift) & mask).unwrap_or(0)
}

/// Extracts a locator's `node_len`-bit node uSID from its IPv6 locator prefix (e.g., `fc00:0:0002::/48` -> `0x0002`).
#[must_use]
pub fn locator_usid(prefix: Ipv6Prefix, format: Srv6SidFormat) -> u32 {
    extract_active_usid(prefix.addr(), format)
}

/// Packs a sequence of `node_len`-bit uSID values into one or more 128-bit IPv6 uSID carriers
/// sharing `block_addr`'s top `block_len` bits (RFC 9800 `NEXT-C-SID`).
///
/// For `F3216`, up to 6 uSIDs pack into a single 128-bit IPv6 address; additional uSIDs spill
/// cleanly into subsequent carrier addresses for the IPv6 SRH `SegmentList`.
#[must_use]
pub fn pack_usid_carriers(
    block_addr: Ipv6Addr,
    usids: &[u32],
    format: Srv6SidFormat,
) -> Vec<Ipv6Addr> {
    if usids.is_empty() {
        return Vec::new();
    }
    let (block_len, node_len, _) = format.bit_lengths();
    let per_carrier = format.max_usids_per_carrier().max(1);
    let block_bits = extract_block_bits(block_addr, format);
    let usid_mask = if node_len >= 32 {
        u128::from(u32::MAX)
    } else {
        (1u128 << node_len) - 1
    };

    let mut carriers = Vec::new();
    for chunk in usids.chunks(per_carrier) {
        let mut raw = block_bits;
        for (slot, &u) in chunk.iter().enumerate() {
            let slot_u8 = u8::try_from(slot).unwrap_or(0);
            let bit_pos = 128u8
                .saturating_sub(block_len.saturating_add(node_len.saturating_mul(slot_u8 + 1)));
            raw |= (u128::from(u) & usid_mask) << bit_pos;
        }
        carriers.push(Ipv6Addr::from(raw));
    }
    carriers
}

/// Executes RFC 9800 `NEXT-C-SID` **SHIFT** on `da`:
/// - If the argument bits below `block_len + node_len` are non-zero, shifts them left by
///   `node_len` bits while preserving the top `block_len`-bit Locator Block and zero-filling
///   the trailing `node_len` bits, returning `Some(next_da)`.
/// - If the argument bits are all zero (end of uSID carrier), returns `None`.
#[must_use]
pub fn shift_usid_da(da: Ipv6Addr, format: Srv6SidFormat) -> Option<Ipv6Addr> {
    if !format.is_usid() {
        return None;
    }
    let (block_len, node_len, _) = format.bit_lengths();
    let prefix_bits = block_len.saturating_add(node_len);
    if node_len == 0 || prefix_bits >= 128 {
        return None;
    }
    let raw = u128::from_be_bytes(da.octets());
    let arg_bits = 128 - prefix_bits;
    let arg_mask = (1u128 << arg_bits) - 1;
    let arg = raw & arg_mask;
    if arg == 0 {
        return None;
    }
    let block_mask = !0u128 << (128 - block_len);
    let shifted = (raw & block_mask) | (arg << node_len);
    Some(Ipv6Addr::from(shifted.to_be_bytes()))
}

/// Constructs a local function SID (e.g., `uA` or `uDT4`) inside `locator_prefix` at function
/// offset `func_id` (placed immediately after `block_len + node_len`).
#[must_use]
pub fn build_locator_function_sid(
    locator_prefix: Ipv6Prefix,
    func_id: u16,
    format: Srv6SidFormat,
) -> Ipv6Addr {
    let (block_len, node_len, func_len) = format.bit_lengths();
    let base = u128::from_be_bytes(locator_prefix.addr().octets());
    let shift = 128u8.saturating_sub(block_len.saturating_add(node_len).saturating_add(func_len));
    let raw = base | (u128::from(func_id) << shift);
    Ipv6Addr::from(raw.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f3216_pack_and_shift_six_usids_and_srh_overflow() {
        let block: Ipv6Addr = "fc00:0::".parse().expect("v6");
        // Pack 4 uSIDs (N1=2, N2=3, N3=4, DT4=0xe001) into a single 128-bit F3216 carrier!
        let carriers = pack_usid_carriers(block, &[2, 3, 4, 0xe001], Srv6SidFormat::UsidF3216);
        assert_eq!(carriers.len(), 1);
        assert_eq!(
            carriers[0],
            "fc00:0:2:3:4:e001::".parse::<Ipv6Addr>().expect("v6")
        );
        assert_eq!(
            extract_active_usid(carriers[0], Srv6SidFormat::UsidF3216),
            2
        );

        // Shift #1 (at N1): fc00:0:3:4:e001::
        let d1 = shift_usid_da(carriers[0], Srv6SidFormat::UsidF3216).expect("shift 1");
        assert_eq!(d1, "fc00:0:3:4:e001::".parse::<Ipv6Addr>().expect("v6"));
        // Shift #2 (at N2): fc00:0:4:e001::
        let d2 = shift_usid_da(d1, Srv6SidFormat::UsidF3216).expect("shift 2");
        assert_eq!(d2, "fc00:0:4:e001::".parse::<Ipv6Addr>().expect("v6"));
        // Shift #3 (at N3): fc00:0:e001::
        let d3 = shift_usid_da(d2, Srv6SidFormat::UsidF3216).expect("shift 3");
        assert_eq!(d3, "fc00:0:e001::".parse::<Ipv6Addr>().expect("v6"));
        // Shift #4: argument is now 0 -> None (end of carrier!)
        assert_eq!(shift_usid_da(d3, Srv6SidFormat::UsidF3216), None);

        // 7 uSIDs spill cleanly into 2 carriers (6 + 1) for SRH!
        let two = pack_usid_carriers(block, &[1, 2, 3, 4, 5, 6, 7], Srv6SidFormat::UsidF3216);
        assert_eq!(two.len(), 2);
        assert_eq!(two[1], "fc00:0:7::".parse::<Ipv6Addr>().expect("v6"));
    }
}
