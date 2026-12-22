//! Pure-Rust Base64 and ASN.1 DER X.509 PEM certificate parser and PKI auditor.

use hier_config_ir::NeutralDeviceConfig;
use serde::{Deserialize, Serialize};

use crate::resiliency_security::FindingSeverity;

use super::{ALL_PROFILES, CryptoFinding, CryptoFindingKind, SECS_PER_DAY, push_finding};

// ===========================================================================
// 4. Embedded X.509 PEM Certificate Auditor (Pure Rust Base64 + ASN.1 DER)
// ===========================================================================

/// Parsed public key type extracted from an X.509 `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum X509PublicKeyType {
    /// RSA (`1.2.840.113549.1.1.1`).
    Rsa,
    /// Elliptic Curve (`1.2.840.10045.2.1`).
    Ec,
    /// Ed25519 (`1.3.101.112`).
    Ed25519,
    /// Ed448 (`1.3.101.113`).
    Ed448,
    /// DSA (`1.2.840.10040.4.1`).
    Dsa,
    /// Unrecognized public key OID.
    Unknown,
}

/// Minimal parsed X.509 `TBSCertificate` metadata extracted without external crates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedX509Cert {
    /// Formatted X.509 subject distinguished name (e.g. `"CN=edge.corp.example"`).
    pub subject: String,
    /// `notBefore` validity start as Unix epoch seconds (UTC).
    pub not_before_epoch: i64,
    /// `notAfter` validity expiration as Unix epoch seconds (UTC).
    pub not_after_epoch: i64,
    /// Dotted signature algorithm OID (e.g. `"1.2.840.113549.1.1.11"`).
    pub signature_algorithm_oid: String,
    /// Human-readable signature algorithm name when recognized.
    pub signature_algorithm_name: String,
    /// Public key algorithm family.
    pub public_key_type: X509PublicKeyType,
    /// Public key bit length (exact modulus bit-length for RSA, curve size for EC/EdDSA).
    pub public_key_bits: usize,
}

/// Extracts and parses all `-----BEGIN CERTIFICATE-----` PEM blocks found in `text`.
#[must_use]
pub fn parse_x509_pem_certificates(text: &str) -> Vec<Result<ParsedX509Cert, String>> {
    const BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
    const END_MARKER: &str = "-----END CERTIFICATE-----";

    let mut results = Vec::new();
    let mut rest = text;
    while let Some(start_idx) = rest.find(BEGIN_MARKER) {
        let after_begin = &rest[start_idx + BEGIN_MARKER.len()..];
        let Some(end_idx) = after_begin.find(END_MARKER) else {
            break;
        };
        let b64_body = &after_begin[..end_idx];
        let parsed = base64_decode(b64_body).and_then(|der| parse_x509_der(&der));
        results.push(parsed);
        rest = &after_begin[end_idx + END_MARKER.len()..];
    }
    results
}

/// Parses a single DER-encoded X.509 `Certificate` (`RFC 5280 §4.1`).
///
/// # Errors
/// Returns a descriptive error string when the DER bytes are truncated or
/// structurally invalid.
pub fn parse_x509_der(der: &[u8]) -> Result<ParsedX509Cert, String> {
    let (cert_tag, cert_body, _) = read_tlv(der)?;
    if cert_tag != 0x30 {
        return Err(format!(
            "expected Certificate SEQUENCE (0x30), got 0x{cert_tag:02x}"
        ));
    }

    let (tbs_tag, tbs_body, _) = read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(format!(
            "expected TBSCertificate SEQUENCE (0x30), got 0x{tbs_tag:02x}"
        ));
    }

    let mut cursor = tbs_body;

    // Optional explicit version [0] (0xA0)
    if let Some(&0xA0) = cursor.first() {
        let (_, _, next) = read_tlv(cursor)?;
        cursor = next;
    }

    // serialNumber INTEGER (0x02)
    let (serial_tag, _, after_serial) = read_tlv(cursor)?;
    if serial_tag != 0x02 {
        return Err(format!(
            "expected serialNumber INTEGER (0x02), got 0x{serial_tag:02x}"
        ));
    }
    cursor = after_serial;

    // signature AlgorithmIdentifier SEQUENCE (0x30)
    let (sig_tag, sig_body, after_sig) = read_tlv(cursor)?;
    if sig_tag != 0x30 {
        return Err(format!(
            "expected signature AlgorithmIdentifier (0x30), got 0x{sig_tag:02x}"
        ));
    }
    let (sig_oid_tag, sig_oid_bytes, _) = read_tlv(sig_body)?;
    if sig_oid_tag != 0x06 {
        return Err(format!(
            "expected signature OID (0x06), got 0x{sig_oid_tag:02x}"
        ));
    }
    let signature_algorithm_oid = decode_oid(sig_oid_bytes)?;
    let signature_algorithm_name = signature_oid_name(&signature_algorithm_oid).to_string();
    cursor = after_sig;

    // issuer Name SEQUENCE (0x30)
    let (issuer_tag, _, after_issuer) = read_tlv(cursor)?;
    if issuer_tag != 0x30 {
        return Err(format!(
            "expected issuer Name (0x30), got 0x{issuer_tag:02x}"
        ));
    }
    cursor = after_issuer;

    // validity SEQUENCE { notBefore Time, notAfter Time }
    let (val_tag, val_body, after_validity) = read_tlv(cursor)?;
    if val_tag != 0x30 {
        return Err(format!(
            "expected validity SEQUENCE (0x30), got 0x{val_tag:02x}"
        ));
    }
    let (not_before_tag, not_before_bytes, val_rest) = read_tlv(val_body)?;
    let not_before_epoch = parse_asn1_time(not_before_tag, not_before_bytes)?;
    let (not_after_tag, not_after_bytes, _) = read_tlv(val_rest)?;
    let not_after_epoch = parse_asn1_time(not_after_tag, not_after_bytes)?;
    cursor = after_validity;

    // subject Name SEQUENCE (0x30)
    let (subj_tag, subj_body, after_subject) = read_tlv(cursor)?;
    if subj_tag != 0x30 {
        return Err(format!(
            "expected subject Name (0x30), got 0x{subj_tag:02x}"
        ));
    }
    let subject = parse_x509_name(subj_body)?;
    cursor = after_subject;

    // subjectPublicKeyInfo SEQUENCE (0x30)
    let (spki_tag, spki_body, _) = read_tlv(cursor)?;
    if spki_tag != 0x30 {
        return Err(format!(
            "expected subjectPublicKeyInfo (0x30), got 0x{spki_tag:02x}"
        ));
    }
    let (public_key_type, public_key_bits) = parse_spki(spki_body)?;

    Ok(ParsedX509Cert {
        subject,
        not_before_epoch,
        not_after_epoch,
        signature_algorithm_oid,
        signature_algorithm_name,
        public_key_type,
        public_key_bits,
    })
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn audit_pki_certificates_device(
    node: &str,
    dev: &NeutralDeviceConfig,
    now_epoch: i64,
    warning_days: u64,
    out: &mut Vec<CryptoFinding>,
) {
    let mut pem_sources: Vec<(String, String)> = Vec::new();

    // 1. Modeled PKI trustpoints in ManagementConfig
    if let Some(pki) = &dev.neutral.effective_management().pki {
        for tp in &pki.trustpoints {
            if !tp.certificate_lines.is_empty() {
                let text = tp.certificate_lines.join("\n");
                if text.contains("-----BEGIN CERTIFICATE-----") {
                    pem_sources.push((format!("trustpoint:{}", tp.name), text));
                }
            }
        }
    }

    // 2. Ring 2 vendor_ext stanzas (e.g. Cisco IOS `crypto pki certificate chain`)
    if let Some(ext) = dev.vendor_ext.as_deref() {
        for (header, lines) in &ext.data().stanzas {
            let combined = lines.join("\n");
            if combined.contains("-----BEGIN CERTIFICATE-----") {
                pem_sources.push((format!("vendor_ext:{header}"), combined));
            }
        }
    }

    // 3. Raw residual tree lines (covers embedded PEM blocks in any dialect)
    if !dev.residual.is_empty() {
        let mut residual_lines = Vec::new();
        for id in dev.residual.tree.descendants(dev.residual.tree.root) {
            if let Some(n) = dev.residual.tree.get(id) {
                residual_lines.push(&*n.text);
            }
        }
        let combined = residual_lines.join("\n");
        if combined.contains("-----BEGIN CERTIFICATE-----") {
            pem_sources.push(("residual".to_string(), combined));
        }
    }

    let warning_secs = i64::try_from(warning_days)
        .unwrap_or(i64::MAX / SECS_PER_DAY)
        .saturating_mul(SECS_PER_DAY);

    for (source_label, text) in pem_sources {
        for (idx, cert_res) in parse_x509_pem_certificates(&text).into_iter().enumerate() {
            let Ok(cert) = cert_res else {
                continue;
            };
            let resource = if cert.subject.is_empty() {
                format!("cert:{source_label}#{idx}")
            } else {
                format!("cert:{}", cert.subject)
            };

            // Expiration check
            if cert.not_after_epoch <= now_epoch {
                let expired_days = (now_epoch - cert.not_after_epoch) / SECS_PER_DAY;
                push_finding(
                    out,
                    node,
                    "pki",
                    resource.clone(),
                    CryptoFindingKind::ExpiredCertificate,
                    FindingSeverity::Critical,
                    format!(
                        "X.509 certificate '{}' expired {expired_days} day(s) ago (not_after={})",
                        cert.subject, cert.not_after_epoch
                    ),
                    &ALL_PROFILES,
                    "Renew and re-enroll the expired X.509 certificate immediately using RSA >= 2048 or ECDSA P-384 with SHA-256/384",
                );
            } else if cert.not_after_epoch - now_epoch <= warning_secs {
                let remaining_days = (cert.not_after_epoch - now_epoch) / SECS_PER_DAY;
                let sev = if remaining_days <= 7 {
                    FindingSeverity::High
                } else {
                    FindingSeverity::Medium
                };
                push_finding(
                    out,
                    node,
                    "pki",
                    resource.clone(),
                    CryptoFindingKind::ExpiringCertificate,
                    sev,
                    format!(
                        "X.509 certificate '{}' expires in {remaining_days} day(s) (threshold <= {warning_days}d)",
                        cert.subject
                    ),
                    &ALL_PROFILES,
                    "Schedule automated X.509 certificate renewal before expiration",
                );
            }

            // Weak signature algorithm OID
            if is_md5_or_md2_sig_oid(&cert.signature_algorithm_oid) {
                push_finding(
                    out,
                    node,
                    "pki",
                    resource.clone(),
                    CryptoFindingKind::WeakCertificateSignature,
                    FindingSeverity::Critical,
                    format!(
                        "X.509 certificate '{}' uses broken {} signature ({})",
                        cert.subject, cert.signature_algorithm_name, cert.signature_algorithm_oid
                    ),
                    &ALL_PROFILES,
                    "Re-issue X.509 certificate signed with SHA-256 or SHA-384",
                );
            } else if is_sha1_sig_oid(&cert.signature_algorithm_oid) {
                push_finding(
                    out,
                    node,
                    "pki",
                    resource.clone(),
                    CryptoFindingKind::WeakCertificateSignature,
                    FindingSeverity::High,
                    format!(
                        "X.509 certificate '{}' uses deprecated {} signature ({})",
                        cert.subject, cert.signature_algorithm_name, cert.signature_algorithm_oid
                    ),
                    &ALL_PROFILES,
                    "Re-issue X.509 certificate signed with SHA-256 or SHA-384",
                );
            }

            // Weak public key size
            if cert.public_key_type == X509PublicKeyType::Rsa && cert.public_key_bits < 2048 {
                push_finding(
                    out,
                    node,
                    "pki",
                    resource,
                    CryptoFindingKind::WeakCertificateKey,
                    FindingSeverity::High,
                    format!(
                        "X.509 certificate '{}' uses weak {}-bit RSA public key (< 2048 bits)",
                        cert.subject, cert.public_key_bits
                    ),
                    &ALL_PROFILES,
                    "Re-issue X.509 certificate with >= 2048-bit (3072+ for CNSA 2.0) RSA or ECDSA P-384 key",
                );
            }
        }
    }
}

fn is_md5_or_md2_sig_oid(oid: &str) -> bool {
    matches!(oid, "1.2.840.113549.1.1.2" | "1.2.840.113549.1.1.4")
}

fn is_sha1_sig_oid(oid: &str) -> bool {
    matches!(
        oid,
        "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" | "1.2.840.10040.4.3"
    )
}

fn signature_oid_name(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.2" => "md2WithRSAEncryption",
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.2.840.10040.4.3" => "dsa-with-sha1",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        _ => "unknown",
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    let mut pad = 0usize;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            pad += 1;
            continue;
        }
        if pad > 0 {
            return Err("unexpected base64 data after padding".to_string());
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 byte 0x{b:02x}")),
        };
        vals.push(v);
    }
    if pad > 2 || !(vals.len() + pad).is_multiple_of(4) {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let (chunks, rem) = vals.as_chunks::<4>();
    for c in chunks {
        out.push((c[0] << 2) | (c[1] >> 4));
        out.push((c[1] << 4) | (c[2] >> 2));
        out.push((c[2] << 6) | c[3]);
    }
    match rem.len() {
        0 => {}
        2 => {
            out.push((rem[0] << 2) | (rem[1] >> 4));
        }
        3 => {
            out.push((rem[0] << 2) | (rem[1] >> 4));
            out.push((rem[1] << 4) | (rem[2] >> 2));
        }
        _ => return Err("invalid base64 trailing quantum".to_string()),
    }
    Ok(out)
}

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated ASN.1 DER TLV".to_string());
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = match len_byte.cmp(&0x80) {
        std::cmp::Ordering::Less => (usize::from(len_byte), 2usize),
        std::cmp::Ordering::Equal => {
            return Err("indefinite ASN.1 length not permitted in DER".to_string());
        }
        std::cmp::Ordering::Greater => {
            let num_octets = usize::from(len_byte & 0x7F);
            if num_octets > 4 || input.len() < 2 + num_octets {
                return Err("invalid or truncated ASN.1 DER long length".to_string());
            }
            let mut len = 0usize;
            for &b in &input[2..2 + num_octets] {
                len = (len << 8) | usize::from(b);
            }
            (len, 2 + num_octets)
        }
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| "ASN.1 DER length overflow".to_string())?;
    if end > input.len() {
        return Err("ASN.1 DER value exceeds buffer".to_string());
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

fn decode_oid(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("empty ASN.1 OID".to_string());
    }
    let first = bytes[0];
    let (c0, c1) = if first < 40 {
        (0u32, u32::from(first))
    } else if first < 80 {
        (1u32, u32::from(first - 40))
    } else {
        (2u32, u32::from(first - 80))
    };
    let mut parts = vec![c0.to_string(), c1.to_string()];
    let mut acc: u64 = 0;
    let mut in_vlq = false;
    for &b in &bytes[1..] {
        in_vlq = true;
        acc = acc
            .checked_shl(7)
            .ok_or_else(|| "ASN.1 OID arc overflow".to_string())?
            | u64::from(b & 0x7F);
        if (b & 0x80) == 0 {
            parts.push(acc.to_string());
            acc = 0;
            in_vlq = false;
        }
    }
    if in_vlq {
        return Err("unterminated ASN.1 OID arc".to_string());
    }
    Ok(parts.join("."))
}

fn parse_x509_name(mut body: &[u8]) -> Result<String, String> {
    let mut rdns = Vec::new();
    while !body.is_empty() {
        let (set_tag, mut set_body, next) = read_tlv(body)?;
        body = next;
        if set_tag != 0x31 {
            continue;
        }
        while !set_body.is_empty() {
            let (atv_tag, atv_body, set_next) = read_tlv(set_body)?;
            set_body = set_next;
            if atv_tag != 0x30 {
                continue;
            }
            let (oid_tag, oid_bytes, val_rest) = read_tlv(atv_body)?;
            if oid_tag != 0x06 {
                continue;
            }
            let (_, val_bytes, _) = read_tlv(val_rest)?;
            let oid = decode_oid(oid_bytes)?;
            let label = match oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                "2.5.4.6" => "C",
                _ => oid.as_str(),
            };
            let text = String::from_utf8_lossy(val_bytes).to_string();
            rdns.push(format!("{label}={text}"));
        }
    }
    Ok(rdns.join(", "))
}

fn parse_spki(spki_body: &[u8]) -> Result<(X509PublicKeyType, usize), String> {
    let (alg_tag, alg_body, rest) = read_tlv(spki_body)?;
    if alg_tag != 0x30 {
        return Err("expected SPKI algorithm SEQUENCE".to_string());
    }
    let (oid_tag, oid_bytes, alg_params) = read_tlv(alg_body)?;
    if oid_tag != 0x06 {
        return Err("expected SPKI algorithm OID".to_string());
    }
    let oid = decode_oid(oid_bytes)?;
    let (bit_tag, bit_bytes, _) = read_tlv(rest)?;
    if bit_tag != 0x03 || bit_bytes.is_empty() {
        return Err("expected SPKI subjectPublicKey BIT STRING".to_string());
    }
    let key_payload = &bit_bytes[1..]; // skip unused-bits byte

    match oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            let (rsa_tag, rsa_body, _) = read_tlv(key_payload)?;
            if rsa_tag != 0x30 {
                return Err("expected RSAPublicKey SEQUENCE".to_string());
            }
            let (mod_tag, mod_bytes, _) = read_tlv(rsa_body)?;
            if mod_tag != 0x02 {
                return Err("expected RSA modulus INTEGER".to_string());
            }
            let trimmed = strip_leading_zero_bytes(mod_bytes);
            let bits = if let Some(&first) = trimmed.first() {
                (trimmed.len() - 1) * 8 + (8 - first.leading_zeros() as usize)
            } else {
                0
            };
            Ok((X509PublicKeyType::Rsa, bits))
        }
        "1.2.840.10045.2.1" => {
            let curve_bits = if !alg_params.is_empty()
                && let Ok((0x06, curve_oid_bytes, _)) = read_tlv(alg_params)
                && let Ok(curve_oid) = decode_oid(curve_oid_bytes)
            {
                match curve_oid.as_str() {
                    "1.2.840.10045.3.1.7" => 256,
                    "1.3.132.0.34" => 384,
                    "1.3.132.0.35" => 521,
                    _ => key_payload.len().saturating_mul(4),
                }
            } else {
                key_payload.len().saturating_mul(4)
            };
            Ok((X509PublicKeyType::Ec, curve_bits))
        }
        "1.3.101.112" => Ok((X509PublicKeyType::Ed25519, 256)),
        "1.3.101.113" => Ok((X509PublicKeyType::Ed448, 448)),
        "1.2.840.10040.4.1" => Ok((X509PublicKeyType::Dsa, key_payload.len() * 8)),
        _ => Ok((X509PublicKeyType::Unknown, key_payload.len() * 8)),
    }
}

fn strip_leading_zero_bytes(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    &bytes[start..]
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<i64, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| "non-UTF8 ASN.1 time".to_string())?;
    let s = s.strip_suffix('Z').unwrap_or(s);
    let (year, rest) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSS
            if s.len() < 12 {
                return Err(format!("invalid UTCTime '{s}'"));
            }
            let yy: i64 = s[0..2].parse().map_err(|_| "invalid UTCTime year")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSS
            if s.len() < 14 {
                return Err(format!("invalid GeneralizedTime '{s}'"));
            }
            let year: i64 = s[0..4]
                .parse()
                .map_err(|_| "invalid GeneralizedTime year")?;
            (year, &s[4..])
        }
        _ => return Err(format!("unexpected ASN.1 time tag 0x{tag:02x}")),
    };
    let month: u32 = rest[0..2].parse().map_err(|_| "invalid month")?;
    let day: u32 = rest[2..4].parse().map_err(|_| "invalid day")?;
    let hour: i64 = rest[4..6].parse().map_err(|_| "invalid hour")?;
    let min: i64 = rest[6..8].parse().map_err(|_| "invalid minute")?;
    let sec: i64 = rest[8..10].parse().map_err(|_| "invalid second")?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(format!(
            "out-of-range ASN.1 date {year}-{month:02}-{day:02}"
        ));
    }
    let days = days_from_civil(year, month, day);
    Ok(days * SECS_PER_DAY + hour * 3600 + min * 60 + sec)
}

/// Howard Hinnant's exact civil-date to Unix days-since-1970-01-01 conversion.
pub(super) const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
