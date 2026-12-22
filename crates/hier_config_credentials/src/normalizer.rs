//! Pure-Rust reversible vendor obfuscation decoders for salt-invariant
//! credential normalization prior to keyed HMAC tokenization.
//!
//! Supported reversible encodings:
//! - **Cisco Type-7** Vigenère XOR obfuscation (`decode_cisco_type7`)
//! - **Juniper Junos `$9$`** reversible encoding (`decode_junos_type9`)
//!
//! Normalizing re-salted ciphertexts to canonical cleartext bytes before HMAC
//! ensures that identical passwords across devices and across backups produce
//! identical `$HC_HMAC$` tokens.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// Classification of the syntactic encoding observed for an extracted secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretEncoding {
    /// Unobfuscated cleartext secret.
    Cleartext,
    /// Cisco Type-7 Vigenère obfuscated string (e.g. `02050D480809`).
    CiscoType7,
    /// Juniper Junos `$9$` reversible encrypted string.
    JunosType9,
    /// Non-reversible vendor hash (e.g. `$1$`, `$5$`, `$6$`, `$8$`, `$9` PBKDF2, `FortiOS` `ENC`).
    VendorHash,
    /// Multi-line PEM private key or Base64 key block.
    Base64OrPem,
    /// Unclassified encoding.
    Unknown,
}

/// Standard 53-byte Cisco Type-7 Vigenère XOR lookup table.
const CISCO_TYPE7_XLAT: &[u8; 53] = b"dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87";

/// Decodes a Cisco Type-7 Vigenère obfuscated password into UTF-8 cleartext.
///
/// Returns `None` if `encoded` does not match the Cisco Type-7 grammar
/// (`<2-digit decimal seed 00..=52><even-length hex bytes>`) or if the decoded
/// bytes are not valid UTF-8.
pub fn decode_cisco_type7(encoded: &str) -> Option<String> {
    let trimmed = encoded.trim();
    if trimmed.len() < 4 || !trimmed.len().is_multiple_of(2) || !trimmed.is_ascii() {
        return None;
    }
    let seed: usize = trimmed[..2].parse().ok()?;
    if seed >= CISCO_TYPE7_XLAT.len() {
        return None;
    }
    let hex_part = &trimmed.as_bytes()[2..];
    let mut out = Vec::with_capacity(hex_part.len() / 2);
    for (idx, chunk) in hex_part.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        let byte = (hi << 4) | lo;
        let key_byte = CISCO_TYPE7_XLAT[(seed + idx) % CISCO_TYPE7_XLAT.len()];
        out.push(byte ^ key_byte);
    }
    String::from_utf8(out).ok()
}

/// Encodes `plaintext` using Cisco Type-7 Vigenère obfuscation with `seed` (`0..=52`).
///
/// Useful for deterministic salt-invariance verification and test vector generation.
pub fn encode_cisco_type7(plaintext: &str, seed: u8) -> Option<String> {
    let seed_idx = usize::from(seed);
    if seed_idx >= CISCO_TYPE7_XLAT.len() {
        return None;
    }
    let mut out = String::with_capacity(2 + plaintext.len() * 2);
    let _ = write!(out, "{seed:02}");
    for (idx, &b) in plaintext.as_bytes().iter().enumerate() {
        let cipher = b ^ CISCO_TYPE7_XLAT[(seed_idx + idx) % CISCO_TYPE7_XLAT.len()];
        let _ = write!(out, "{cipher:02X}");
    }
    Some(out)
}

/// Juniper Junos `$9$` 65-character alphabet (`FAMILY[0..4]` concatenated).
const JUNOS_NUM_ALPHA: &[u8; 65] =
    b"QzF3n6/9CAtpu0OB1IREhcSyrleKvMW8LXx7N-dVbwsY2g4oaJZGUDjiHkq.mPf5T";

/// Family prefix lengths: family 0 -> 15 (extra 3), family 1 -> 20 (extra 2),
/// family 2 -> 20 (extra 1), family 3 -> 10 (extra 0).
const fn junos_extra_for_index(idx: usize) -> usize {
    if idx < 15 {
        3
    } else if idx < 35 {
        2
    } else if idx < 55 {
        1
    } else {
        0
    }
}

/// Bit-weight schedule for Junos `$9$` gap decoding (cycles every 7 output bytes).
const JUNOS_ENCODING: [&[u8]; 7] = [
    &[1, 4, 32],
    &[1, 16, 32],
    &[1, 8, 32],
    &[1, 64],
    &[1, 32],
    &[1, 4, 16, 128],
    &[1, 32, 64],
];

fn junos_alpha_index(byte: u8) -> Option<usize> {
    JUNOS_NUM_ALPHA.iter().position(|&b| b == byte)
}

/// Decodes a Juniper Junos `$9$` reversible encrypted password into UTF-8 cleartext.
///
/// Returns `None` if `encoded` does not begin with `"$9$"`, contains characters
/// outside the Junos `$9$` alphabet, is truncated, or decodes to non-UTF-8 bytes.
pub fn decode_junos_type9(encoded: &str) -> Option<String> {
    let trimmed = encoded.trim().trim_matches('"').trim_matches('\'');
    let rest = trimmed.strip_prefix("$9$")?.as_bytes();
    if rest.is_empty() {
        return None;
    }

    let first = rest[0];
    let first_idx = junos_alpha_index(first)?;
    let extra_len = junos_extra_for_index(first_idx);
    if rest.len() < 1 + extra_len {
        return None;
    }

    let mut pos = 1 + extra_len;
    let mut prev = first;
    let mut out = Vec::new();

    while pos < rest.len() {
        let weights = JUNOS_ENCODING[out.len() % JUNOS_ENCODING.len()];
        if pos + weights.len() > rest.len() {
            return None;
        }
        let mut decoded_byte: u16 = 0;
        for &weight in weights {
            let cur = rest[pos];
            pos += 1;
            let cur_idx = junos_alpha_index(cur)?;
            let prev_idx = junos_alpha_index(prev)?;
            let gap = (cur_idx + JUNOS_NUM_ALPHA.len() - prev_idx) % JUNOS_NUM_ALPHA.len();
            let adjusted = gap.checked_sub(1)?;
            decoded_byte =
                decoded_byte.checked_add(u16::try_from(adjusted).ok()? * u16::from(weight))?;
            prev = cur;
        }
        let byte = u8::try_from(decoded_byte).ok()?;
        out.push(byte);
    }

    String::from_utf8(out).ok()
}

/// Encodes `plaintext` into a Juniper Junos `$9$` string using deterministic
/// salt character `salt` (must be in the Junos `$9$` alphabet) and `extra_pad`
/// fill character.
///
/// Useful for deterministic salt-invariance verification and test vector generation.
pub fn encode_junos_type9(plaintext: &str, salt: char) -> Option<String> {
    let salt_byte = u8::try_from(salt).ok()?;
    let salt_idx = junos_alpha_index(salt_byte)?;
    let extra_len = junos_extra_for_index(salt_idx);

    let mut out = String::from("$9$");
    out.push(salt);
    for i in 0..extra_len {
        let pad_char = JUNOS_NUM_ALPHA[(salt_idx + i + 1) % JUNOS_NUM_ALPHA.len()] as char;
        out.push(pad_char);
    }

    let mut prev = salt_byte;
    for (byte_idx, &plain_byte) in plaintext.as_bytes().iter().enumerate() {
        let weights = JUNOS_ENCODING[byte_idx % JUNOS_ENCODING.len()];
        let gaps = junos_gap_encode(plain_byte, weights);
        for gap in gaps {
            let prev_idx = junos_alpha_index(prev)?;
            let next_idx = (prev_idx + usize::from(gap) + 1) % JUNOS_NUM_ALPHA.len();
            let next_byte = JUNOS_NUM_ALPHA[next_idx];
            out.push(next_byte as char);
            prev = next_byte;
        }
    }
    Some(out)
}

fn junos_gap_encode(plain_byte: u8, weights: &[u8]) -> Vec<u8> {
    let mut rem = plain_byte;
    let mut gaps = vec![0u8; weights.len()];
    for (idx, &weight) in weights.iter().enumerate().rev() {
        gaps[idx] = rem / weight;
        rem %= weight;
    }
    gaps
}

/// Normalizes an extracted raw secret value into canonical bytes before keyed
/// HMAC tokenization.
///
/// Reversible Cisco Type-7 and Juniper Junos `$9$` encodings are decoded to
/// their underlying cleartext bytes so that re-salted backups of the same
/// secret hash to the exact same `$HC_HMAC$` token. Non-reversible encodings
/// and cleartext values are returned as their trimmed UTF-8 bytes.
pub fn normalize_secret(raw: &str, encoding: SecretEncoding) -> Vec<u8> {
    let trimmed = raw.trim();
    match encoding {
        SecretEncoding::CiscoType7 => {
            if let Some(decoded) = decode_cisco_type7(trimmed) {
                return decoded.into_bytes();
            }
        }
        SecretEncoding::JunosType9 => {
            if let Some(decoded) = decode_junos_type9(trimmed) {
                return decoded.into_bytes();
            }
        }
        SecretEncoding::Cleartext
        | SecretEncoding::VendorHash
        | SecretEncoding::Base64OrPem
        | SecretEncoding::Unknown => {
            if trimmed.starts_with("$9$")
                && let Some(decoded) = decode_junos_type9(trimmed)
            {
                return decoded.into_bytes();
            }
        }
    }
    trimmed.as_bytes().to_vec()
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
