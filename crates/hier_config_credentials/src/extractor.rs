//! Multi-vendor hybrid lineage + grammar secret span extractor.
//!
//! Extracts exact UTF-8 byte spans (`SecretSpan`) for all four credential
//! categories across all 14 supported [`Platform`] variants:
//! - [`SecretCategory::LocalAndAaa`]
//! - [`SecretCategory::RoutingAndFhrp`]
//! - [`SecretCategory::VpnAndCrypto`]
//! - [`SecretCategory::ManagementAndTelemetry`]
//!
//! Supports single-line secrets, multi-secret-per-line constructs (e.g. `SNMPv3`
//! `auth` + `priv` keys on one line), and multi-line PEM private key blocks,
//! while strictly avoiding false positives on interface descriptions, banners,
//! route-maps, prefix-lists, community-lists, and ACL remarks.

use std::sync::LazyLock;

use hier_config_core::Platform;
use regex::Regex;
use serde::{Deserialize, Serialize};

use super::normalizer::{SecretEncoding, decode_cisco_type7, decode_junos_type9};
use super::tokens::{compute_line_starts, is_placeholder, line_number_for_offset};

/// Semantic category of an extracted credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretCategory {
    /// Local user accounts, enable secrets, and AAA (TACACS+/RADIUS) keys.
    LocalAndAaa,
    /// Routing protocol (BGP, OSPF, IS-IS, key-chain) and FHRP (HSRP/VRRP) auth keys.
    RoutingAndFhrp,
    /// VPN (IKE/IPsec/WireGuard), MACsec/MKA, and TLS/PKI private keys.
    VpnAndCrypto,
    /// SNMP communities, `SNMPv3` auth/priv keys, NTP auth keys, and API/webhook tokens.
    ManagementAndTelemetry,
}

/// Exact UTF-8 byte span of a raw (unredacted) secret in configuration text.
///
/// Intentionally stores only byte offsets and metadata—never the secret value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSpan {
    /// Inclusive UTF-8 byte offset in the input configuration text.
    pub start: usize,
    /// Exclusive UTF-8 byte offset in the input configuration text.
    pub end: usize,
    /// 1-based line number where the secret starts.
    pub line_number: usize,
    /// Semantic credential category.
    pub category: SecretCategory,
    /// Observed syntactic encoding (used for reversible normalization before HMAC).
    pub encoding: SecretEncoding,
}

/// Non-secret keywords that must never be mistaken for a credential token.
const RESERVED_NON_SECRETS: &[&str] = &[
    "0",
    "1",
    "2",
    "3",
    "4",
    "5",
    "6",
    "7",
    "8",
    "9",
    "ro",
    "rw",
    "md5",
    "sha",
    "sha1",
    "sha-1",
    "sha256",
    "sha-256",
    "sha512",
    "sha-512",
    "des",
    "3des",
    "aes",
    "aes128",
    "aes-128",
    "aes192",
    "aes-192",
    "aes256",
    "aes-256",
    "auth",
    "priv",
    "v1",
    "v2c",
    "v3",
    "clear",
    "encrypted",
    "plaintext",
    "ciphertext",
    "cipher",
    "simple",
    "ascii",
    "ascii-text",
    "hex",
    "hexadecimal",
    "local",
    "remote",
    "level",
    "enc",
    "none",
    "default",
    "null",
    "text",
    "key-string",
    "key-chain",
    "localizedkey",
];

struct LineRule {
    regex: Regex,
    secret_group: usize,
    type_group: Option<usize>,
    default_category: SecretCategory,
    force_encoding: Option<SecretEncoding>,
}

static PEM_PRIVATE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[ \t]*\r?\n([\s\S]*?)^[ \t]*-----END [A-Z0-9 ]*PRIVATE KEY-----")
        .expect("PEM private key regex must compile")
});

static SNMPV3_AUTH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(?:auth(?:entication)?(?:-(?:md5|sha|sha1|sha256|sha512|sha-256|sha-512))?)\s+(?:(?:md5|sha|sha1|sha256|sha512|sha-256|sha-512)\s+)?(?:(?:authentication-password|encrypted-password|plaintext-password|password|localizedkey|key)\s+)?(?:(?P<ty>[0-9]|plaintext|ciphertext|encrypted|clear)\s+)?(?P<val>"[^"]+"|'[^']+'|\S+)"#,
    )
    .expect("SNMPv3 auth regex must compile")
});

static SNMPV3_PRIV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(?:priv(?:acy)?(?:-(?:des|3des|aes|aes128|aes192|aes256|aes-128|aes-192|aes-256))?)\s+(?:(?:des|3des|aes|aes128|aes192|aes256|aes-128|aes-192|aes-256)\s+(?:(?:128|192|256)\s+)?)?(?:(?:privacy-password|encrypted-password|plaintext-password|password|localizedkey|key)\s+)?(?:(?P<ty>[0-9]|plaintext|ciphertext|encrypted|clear)\s+)?(?P<val>"[^"]+"|'[^']+'|\S+)"#,
    )
    .expect("SNMPv3 priv regex must compile")
});

static FORTIOS_ENC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\bset\s+(?:password|passwd|psksecret|auth-pwd|priv-pwd|shared-secret|secret|md5-key|authentication-key|key|private-key)\s+ENC\s+(?P<val>"[^"]+"|'[^']+'|\S+)"#,
    )
    .expect("FortiOS ENC regex must compile")
});

type LineRuleSpec = (
    &'static str,
    usize,
    Option<usize>,
    SecretCategory,
    Option<SecretEncoding>,
);

static LINE_RULES: LazyLock<Vec<LineRule>> = LazyLock::new(|| {
    let specs: &[LineRuleSpec] = &[
        // FortiOS `set <secret_field> <value>` (non-ENC; ENC handled separately).
        (
            r#"(?i)\bset\s+(?:password|passwd|psksecret|auth-pwd|priv-pwd|shared-secret|md5-key|authentication-key)\s+(?P<val>"[^"]+"|'[^']+'|\S+)"#,
            1,
            None,
            SecretCategory::LocalAndAaa,
            None,
        ),
        // SNMP community (IOS / NX-OS / IOS-XR / EOS / AOS-CX / ProCurve / Junos / VyOS).
        (
            r#"(?i)\b(?:snmp-server|snmp)\s+community\s+(?P<val>"[^"]+"|'[^']+'|\S+)"#,
            1,
            None,
            SecretCategory::ManagementAndTelemetry,
            None,
        ),
        // NTP authentication-key <id> <alg> <secret> [type].
        (
            r#"(?i)\bntp\s+authentication-key\s+\d+\s+(?:md5|sha1|sha256|sha-1|sha-256|hmac-sha1|hmac-sha256)\s+(?:([0-9])\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::ManagementAndTelemetry,
            None,
        ),
        // Cisco ISAKMP / IKEv2 / WireGuard / VPN pre-shared keys.
        (
            r#"(?i)\bcrypto\s+isakmp\s+key\s+(?:([0-9])\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::VpnAndCrypto,
            None,
        ),
        (
            r#"(?i)\b(?:pre-shared-key|pre-shared-secret|preshared-key|psksecret)\s+(?:(?:local|remote)\s+)?(?:(?:ascii-text|ascii|hexadecimal|hex|key)\s+)?(?:([0-9]|encrypted|clear|plaintext|ciphertext)\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::VpnAndCrypto,
            None,
        ),
        (
            r#"(?i)\bprivate-key\s+(?:([0-9]|encrypted|clear)\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::VpnAndCrypto,
            None,
        ),
        // OSPF message-digest-key <id> md5 [type] <secret>.
        (
            r#"(?i)\bmessage-digest-key\s+\d+\s+md5\s+(?:([0-9]|encrypted|clear)\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::RoutingAndFhrp,
            None,
        ),
        // VyOS OSPF md5-key.
        (
            r#"(?i)\bmd5-key\s+("[^"]+"|'[^']+'|\S+)"#,
            1,
            None,
            SecretCategory::RoutingAndFhrp,
            None,
        ),
        // FHRP / OSPF / BGP key-string [type] <secret>.
        (
            r#"(?i)\bkey-string\s+(?:([0-9]|encrypted|clear|plaintext|ciphertext)\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::RoutingAndFhrp,
            None,
        ),
        // HSRP / VRRP `authentication text <secret>`.
        (
            r#"(?i)\b(?:standby|vrrp)\s+\d+\s+authentication\s+text\s+("[^"]+"|'[^']+'|\S+)"#,
            1,
            None,
            SecretCategory::RoutingAndFhrp,
            None,
        ),
        // Routing/Junos `authentication-key [type] <secret>`.
        (
            r#"(?i)\bauthentication-key\s+(?:([0-9]|encrypted|clear|plaintext|ciphertext)\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::RoutingAndFhrp,
            None,
        ),
        // BGP `neighbor <peer> password [type] <secret>`.
        (
            r#"(?i)\bneighbor\s+\S+\s+password\s+(?:([0-9]|encrypted|clear|plaintext|ciphertext)\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::RoutingAndFhrp,
            None,
        ),
        // Enable secret / enable password.
        (
            r#"(?i)\benable\s+(?:secret|password)\s+(?:level\s+\d+\s+)?(?:([0-9]|sha512|md5|plaintext|ciphertext|encrypted|clear)\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::LocalAndAaa,
            None,
        ),
        // Encrypted / plaintext passwords (Junos, VyOS, AOS-CX, ProCurve, Huawei, Comware).
        (
            r#"(?i)\b(?:encrypted-password|plaintext-password|authentication-password|privacy-password)\s+("[^"]+"|'[^']+'|\S+)"#,
            1,
            None,
            SecretCategory::LocalAndAaa,
            None,
        ),
        // TACACS / RADIUS shared keys.
        (
            r#"(?i)\b(?:tacacs-server|radius-server|shared-secret|shared-key)\b.*?\b(?:key|shared-secret|shared-key)\s+(?:([0-9]|plaintext|ciphertext|cipher|simple|encrypted|clear)\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::LocalAndAaa,
            None,
        ),
        // Bearer / API / webhook tokens.
        (
            r#"(?i)\b(?:bearer-token|api-key|api-token|webhook-secret|authorization\s+bearer)\s+("[^"]+"|'[^']+'|\S+)"#,
            1,
            None,
            SecretCategory::ManagementAndTelemetry,
            None,
        ),
        // Generic `secret` / `password` directive (with optional type prefix).
        (
            r#"(?i)\b(?:secret|password)\s+(?:(?:level\s+\d+\s+)?([0-9]|sha512|md5|plaintext|ciphertext|cipher|simple|irreversible-cipher|encrypted|clear)\s+)?("[^"]+"|'[^']+'|\S+)"#,
            2,
            Some(1),
            SecretCategory::LocalAndAaa,
            None,
        ),
        // Context-qualified `key [type] <secret>` (only under AAA/VPN/routing/key-chain).
        (
            r#"(?i)^\s*key\s+(?:([0-9]|plaintext|ciphertext|encrypted|clear)\s+)?("[^"]+"|'[^']+'|\S+)\s*$"#,
            2,
            Some(1),
            SecretCategory::LocalAndAaa,
            None,
        ),
    ];

    specs
        .iter()
        .map(
            |&(pattern, secret_group, type_group, default_category, force_encoding)| LineRule {
                regex: Regex::new(pattern).expect("credential extraction regex must compile"),
                secret_group,
                type_group,
                default_category,
                force_encoding,
            },
        )
        .collect()
});

#[derive(Debug, Default)]
struct LineageStack {
    frames: Vec<(usize, String)>,
}

impl LineageStack {
    fn update(&mut self, indent: usize, trimmed_lower: &str) {
        while let Some(&(top_indent, _)) = self.frames.last() {
            if top_indent >= indent {
                self.frames.pop();
            } else {
                break;
            }
        }
        self.frames.push((indent, trimmed_lower.to_string()));
    }

    fn classify(&self, line_lower: &str, default_cat: SecretCategory) -> SecretCategory {
        if line_lower.contains("snmp")
            || line_lower.contains("auth-pwd")
            || line_lower.contains("priv-pwd")
            || line_lower.contains("privacy-password")
            || line_lower.contains("bearer")
            || line_lower.contains("api-key")
            || line_lower.contains("api-token")
            || line_lower.contains("webhook")
            || line_lower.contains("ntp ")
        {
            return SecretCategory::ManagementAndTelemetry;
        }
        if line_lower.contains("psksecret")
            || line_lower.contains("pre-shared")
            || line_lower.contains("preshared")
            || line_lower.contains("isakmp")
            || line_lower.contains("private-key")
            || line_lower.contains("wireguard")
        {
            return SecretCategory::VpnAndCrypto;
        }
        if line_lower.contains("protocols bgp")
            || line_lower.contains("protocols ospf")
            || line_lower.contains("protocols isis")
            || line_lower.contains("protocols vrrp")
            || line_lower.contains("md5-key")
            || line_lower.contains("message-digest-key")
            || line_lower.contains("key-string")
        {
            return SecretCategory::RoutingAndFhrp;
        }

        // Inspect enclosing lineage frames from innermost to outermost.
        for (_, frame) in self.frames.iter().rev().skip(1) {
            if frame.starts_with("config system snmp")
                || frame.starts_with("snmp")
                || frame.starts_with("service snmp")
                || frame.starts_with("ntp")
            {
                return SecretCategory::ManagementAndTelemetry;
            }
            if frame.starts_with("crypto ")
                || frame.starts_with("config vpn")
                || frame.starts_with("vpn ")
                || frame.starts_with("security ike")
                || frame.starts_with("security ipsec")
                || frame.starts_with("macsec")
                || frame.starts_with("mka")
            {
                return SecretCategory::VpnAndCrypto;
            }
            if frame.starts_with("router bgp")
                || frame.starts_with("router ospf")
                || frame.starts_with("router isis")
                || frame.starts_with("router eigrp")
                || frame.starts_with("router rip")
                || frame.starts_with("key chain")
                || frame.starts_with("interface ")
                || frame.starts_with("vrrp")
                || frame.starts_with("standby")
                || frame.starts_with("hsrp")
                || frame.starts_with("config router")
            {
                return SecretCategory::RoutingAndFhrp;
            }
            if frame.starts_with("tacacs")
                || frame.starts_with("radius")
                || frame.starts_with("aaa")
                || frame.starts_with("username")
                || frame.starts_with("config user")
                || frame.starts_with("config system admin")
                || frame.starts_with("line ")
            {
                return SecretCategory::LocalAndAaa;
            }
        }
        default_cat
    }

    fn allows_bare_key_directive(&self) -> bool {
        self.frames.iter().rev().skip(1).any(|(_, frame)| {
            frame.starts_with("tacacs")
                || frame.starts_with("radius")
                || frame.starts_with("aaa")
                || frame.starts_with("crypto ")
                || frame.starts_with("key chain")
                || frame.starts_with("config vpn")
                || frame.starts_with("macsec")
                || frame.starts_with("mka")
        })
    }

    fn in_fortios_snmp_community(&self) -> bool {
        self.frames
            .iter()
            .rev()
            .skip(1)
            .any(|(_, frame)| frame.starts_with("config system snmp community"))
    }
}

/// Extracts all unredacted credential spans from `config_text` for `platform`.
///
/// Returned spans are sorted by `start` byte offset and guaranteed to be
/// mutually non-overlapping. Existing canonical placeholders (`$HC_HMAC$`,
/// `$HC_ENC$`, `$HC_REF$`, `<REDACTED>`, `$HC_REDACTED$`) are skipped so
/// redaction and encryption are strictly idempotent.
pub fn extract_secret_spans(platform: Platform, config_text: &str) -> Vec<SecretSpan> {
    let line_starts = compute_line_starts(config_text);
    let mut spans: Vec<SecretSpan> = Vec::new();

    // 1. Multi-line PEM private key blocks.
    let mut covered_ranges: Vec<(usize, usize)> = Vec::new();
    for cap in PEM_PRIVATE_KEY_RE.captures_iter(config_text) {
        if let Some(full) = cap.get(0) {
            covered_ranges.push((full.start(), full.end()));
        }
        if let Some(body) = cap.get(1) {
            let trimmed = body.as_str().trim();
            if !trimmed.is_empty() && !is_placeholder(trimmed) {
                let trim_start = body.start()
                    + body
                        .as_str()
                        .find(|c: char| !c.is_whitespace())
                        .unwrap_or(0);
                let trim_end = trim_start + trimmed.len();
                spans.push(SecretSpan {
                    start: trim_start,
                    end: trim_end,
                    line_number: line_number_for_offset(&line_starts, trim_start),
                    category: SecretCategory::VpnAndCrypto,
                    encoding: SecretEncoding::Base64OrPem,
                });
            }
        }
    }

    // 2. Per-line hybrid lineage + grammar scan.
    let mut lineage = LineageStack::default();
    let mut banner_delim: Option<char> = None;
    let mut offset = 0usize;

    for (line_idx, raw_line) in config_text.split_inclusive('\n').enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let line_start = offset;
        offset += raw_line.len();

        // Skip lines already covered by multi-line PEM blocks.
        if covered_ranges
            .iter()
            .any(|&(s, e)| line_start >= s && line_start < e)
        {
            continue;
        }

        // Track multi-line CLI banners so banner text is never over-scrubbed.
        if let Some(delim) = banner_delim {
            if line.contains(delim) {
                banner_delim = None;
            }
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_line(trimmed) {
            continue;
        }

        let indent = line.len() - line.trim_start().len();
        let lower = trimmed.to_ascii_lowercase();

        if let Some(delim) = detect_banner_start(&lower, trimmed) {
            // Single-line banner ends on the same line; multi-line sets state.
            let after_first = trimmed
                .find(delim)
                .map_or("", |pos| &trimmed[pos + delim.len_utf8()..]);
            if !after_first.contains(delim) {
                banner_delim = Some(delim);
            }
            continue;
        }

        lineage.update(indent, &lower);

        if is_non_secret_line(&lower) {
            continue;
        }

        extract_line_spans(
            platform, line, line_start, line_no, &lower, &lineage, &mut spans,
        );
    }

    spans.sort_by_key(|s| (s.start, s.end));
    deduplicate_overlapping_spans(spans)
}

fn extract_line_spans(
    platform: Platform,
    line: &str,
    line_start: usize,
    line_no: usize,
    lower: &str,
    lineage: &LineageStack,
    out: &mut Vec<SecretSpan>,
) {
    let mut line_spans: Vec<SecretSpan> = Vec::new();

    // Multi-secret SNMPv3 lines (`auth ... priv ...` on the same line).
    if lower.contains("snmp") && (lower.contains("auth") || lower.contains("priv")) {
        for re in [&*SNMPV3_AUTH_RE, &*SNMPV3_PRIV_RE] {
            for cap in re.captures_iter(line) {
                if let Some(m) = cap.name("val") {
                    let ty = cap.name("ty").map(|t| t.as_str());
                    push_candidate_span(
                        line,
                        line_start,
                        line_no,
                        m.start(),
                        m.end(),
                        ty,
                        SecretCategory::ManagementAndTelemetry,
                        None,
                        &mut line_spans,
                    );
                }
            }
        }
        if !line_spans.is_empty() {
            out.extend(line_spans);
            return;
        }
    }

    // FortiOS `set <field> ENC <cipher>` lines.
    if (platform == Platform::FortinetFortios || lower.starts_with("set "))
        && let Some(cap) = FORTIOS_ENC_RE.captures(line)
        && let Some(m) = cap.name("val")
    {
        let cat = lineage.classify(lower, SecretCategory::LocalAndAaa);
        push_candidate_span(
            line,
            line_start,
            line_no,
            m.start(),
            m.end(),
            Some("ENC"),
            cat,
            Some(SecretEncoding::VendorHash),
            &mut line_spans,
        );
        if !line_spans.is_empty() {
            out.extend(line_spans);
            return;
        }
    }

    // FortiOS `config system snmp community` -> `set name <community>`.
    if lineage.in_fortios_snmp_community()
        && let Some(rest) = lower.strip_prefix("set name ")
        && !rest.trim().is_empty()
        && let Some(idx) = line.to_ascii_lowercase().find("set name ")
    {
        let val_start = idx + "set name ".len();
        let val_slice = line[val_start..].trim_end();
        let val_end = val_start + val_slice.len();
        push_candidate_span(
            line,
            line_start,
            line_no,
            val_start,
            val_end,
            None,
            SecretCategory::ManagementAndTelemetry,
            None,
            &mut line_spans,
        );
        if !line_spans.is_empty() {
            out.extend(line_spans);
            return;
        }
    }

    // Standard single-line and multi-rule matching.
    for rule in LINE_RULES.iter() {
        // Bare `key <secret>` only applies inside AAA/VPN/routing/key-chain lineage.
        if lower.starts_with("key ") && !lineage.allows_bare_key_directive() {
            continue;
        }
        for cap in rule.regex.captures_iter(line) {
            let Some(m) = cap.get(rule.secret_group) else {
                continue;
            };
            let ty = rule.type_group.and_then(|g| cap.get(g)).map(|t| t.as_str());
            let cat = lineage.classify(lower, rule.default_category);
            push_candidate_span(
                line,
                line_start,
                line_no,
                m.start(),
                m.end(),
                ty,
                cat,
                rule.force_encoding,
                &mut line_spans,
            );
        }
        if !line_spans.is_empty() {
            break;
        }
    }

    out.extend(line_spans);
}

#[allow(clippy::too_many_arguments)]
fn push_candidate_span(
    line: &str,
    line_start: usize,
    line_no: usize,
    raw_start: usize,
    raw_end: usize,
    type_hint: Option<&str>,
    category: SecretCategory,
    force_encoding: Option<SecretEncoding>,
    out: &mut Vec<SecretSpan>,
) {
    let raw = &line[raw_start..raw_end];
    // Strip surrounding quotes and trailing Junos semicolons from the span so
    // replacing `[start..end]` preserves quotes and syntax delimiters cleanly.
    let (inner_start, inner_end) = trim_delimiters(raw, raw_start, raw_end);
    if inner_start >= inner_end {
        return;
    }
    let val = &line[inner_start..inner_end];
    if is_placeholder(val) || is_reserved_non_secret(val) {
        return;
    }

    let encoding = force_encoding.unwrap_or_else(|| detect_encoding(val, type_hint));
    let abs_start = line_start + inner_start;
    let abs_end = line_start + inner_end;

    // Avoid overlapping spans within the same line.
    if out
        .iter()
        .any(|existing| abs_start < existing.end && abs_end > existing.start)
    {
        return;
    }

    out.push(SecretSpan {
        start: abs_start,
        end: abs_end,
        line_number: line_no,
        category,
        encoding,
    });
}

fn trim_delimiters(raw: &str, start: usize, end: usize) -> (usize, usize) {
    let mut s = start;
    let mut e = end;
    let mut slice = raw;

    if slice.ends_with(';') {
        slice = &slice[..slice.len() - 1];
        e -= 1;
    }
    if (slice.starts_with('"') && slice.ends_with('"') && slice.len() >= 2)
        || (slice.starts_with('\'') && slice.ends_with('\'') && slice.len() >= 2)
    {
        s += 1;
        e -= 1;
    }
    (s, e)
}

fn detect_encoding(value: &str, type_hint: Option<&str>) -> SecretEncoding {
    if value.starts_with("$9$") && decode_junos_type9(value).is_some() {
        return SecretEncoding::JunosType9;
    }
    if let Some(ty) = type_hint {
        let lower_ty = ty.to_ascii_lowercase();
        if lower_ty == "7" && decode_cisco_type7(value).is_some() {
            return SecretEncoding::CiscoType7;
        }
        if matches!(
            lower_ty.as_str(),
            "4" | "5" | "6" | "8" | "9" | "enc" | "ciphertext" | "cipher" | "sha512" | "md5"
        ) {
            return SecretEncoding::VendorHash;
        }
    }
    if value.starts_with("$1$")
        || value.starts_with("$5$")
        || value.starts_with("$6$")
        || value.starts_with("$8$")
    {
        return SecretEncoding::VendorHash;
    }
    SecretEncoding::Cleartext
}

fn is_reserved_non_secret(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    RESERVED_NON_SECRETS.contains(&lower.as_str())
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with('!') || trimmed.starts_with('#') || trimmed.starts_with("/*")
}

fn is_non_secret_line(lower: &str) -> bool {
    const NON_SECRET_PREFIXES: &[&str] = &[
        "description ",
        "remark ",
        "route-map ",
        "policy-map ",
        "class-map ",
        "ip prefix-list ",
        "ipv6 prefix-list ",
        "ip community-list ",
        "ip extcommunity-list ",
        "ip as-path ",
        "bgp community-list ",
        "hostname ",
        "sysname ",
        "alias ",
        "set description ",
        "set comments ",
        "set system host-name ",
        "set system login message ",
        "set system login announcement ",
        "no ",
    ];
    NON_SECRET_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn detect_banner_start(lower: &str, original_trimmed: &str) -> Option<char> {
    if !lower.starts_with("banner ") {
        return None;
    }
    let mut parts = original_trimmed.split_whitespace();
    let _banner = parts.next()?;
    let _kind = parts.next()?;
    let rest_token = parts.next()?;
    rest_token.chars().next()
}

fn deduplicate_overlapping_spans(spans: Vec<SecretSpan>) -> Vec<SecretSpan> {
    let mut out: Vec<SecretSpan> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = out.last()
            && span.start < last.end
        {
            continue;
        }
        out.push(span);
    }
    out
}
