//! VPN/MACsec, management plane, and routing/FHRP cryptographic posture auditors.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{
    FhrpProtocol, ManagementApiKind, NeutralDeviceConfig, SnmpV3SecurityLevel, TunnelConfig,
};
use hier_config_topology::NetworkSnapshot;

use crate::resiliency_security::FindingSeverity;

use super::{
    ALL_PROFILES, CryptoComplianceProfile, CryptoFinding, CryptoFindingKind,
    MODERN_CRYPTO_PROFILES, push_finding,
};

// ===========================================================================
// 1. VPN / IKE / IPsec / MACsec Auditor & Peer Symmetry Checker
// ===========================================================================

#[derive(Debug, Clone, Default)]
struct VpnProfileCrypto {
    ike_versions: BTreeSet<u8>,
    ciphers: BTreeSet<String>,
    hashes: BTreeSet<String>,
    dh_groups: BTreeSet<u16>,
    transform_sets: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct DeviceVpnCrypto {
    /// Named `IPsec` transform sets (`crypto ipsec transform-set <NAME> ...`).
    transform_sets: BTreeMap<String, VpnProfileCrypto>,
    /// Named `IPsec` profiles (`crypto ipsec profile <NAME>`).
    ipsec_profiles: BTreeMap<String, VpnProfileCrypto>,
    /// Device-wide IKE policies / proposals aggregated.
    device_ike: VpnProfileCrypto,
}

impl DeviceVpnCrypto {
    fn effective_for_profile(&self, profile_name: Option<&str>) -> VpnProfileCrypto {
        let mut eff = self.device_ike.clone();
        if let Some(name) = profile_name
            && let Some(prof) = self.ipsec_profiles.get(name)
        {
            eff.ike_versions.extend(prof.ike_versions.iter().copied());
            eff.ciphers.extend(prof.ciphers.iter().cloned());
            eff.hashes.extend(prof.hashes.iter().cloned());
            eff.dh_groups.extend(prof.dh_groups.iter().copied());
            for ts_name in &prof.transform_sets {
                if let Some(ts) = self.transform_sets.get(ts_name) {
                    eff.ciphers.extend(ts.ciphers.iter().cloned());
                    eff.hashes.extend(ts.hashes.iter().cloned());
                    eff.dh_groups.extend(ts.dh_groups.iter().copied());
                }
            }
        } else if self.ipsec_profiles.is_empty()
            && self.transform_sets.len() == 1
            && let Some(ts) = self.transform_sets.values().next()
        {
            eff.ciphers.extend(ts.ciphers.iter().cloned());
            eff.hashes.extend(ts.hashes.iter().cloned());
            eff.dh_groups.extend(ts.dh_groups.iter().copied());
        }
        eff
    }
}

pub(super) fn is_vpn_lineage(joined_lower: &str) -> bool {
    joined_lower.contains("isakmp")
        || joined_lower.contains("ikev2")
        || joined_lower.contains("ike ")
        || joined_lower.contains("ipsec")
        || joined_lower.contains("phase1")
        || joined_lower.contains("phase2")
        || joined_lower.contains("transform-set")
}

pub(super) fn is_macsec_lineage(joined_lower: &str) -> bool {
    joined_lower.contains("macsec") || joined_lower.contains("mka policy")
}

pub(super) fn extract_vpn_resource(lineage: &[String]) -> String {
    lineage
        .first()
        .map_or_else(|| "vpn".to_string(), |s| s.trim().to_string())
}

pub(super) fn detect_weak_vpn_ciphers(tokens: &[String]) -> Vec<&'static str> {
    let mut found = Vec::new();
    for tok in tokens {
        let t = tok.as_str();
        // Match exact algorithm tokens or hyphenated cipher-hash forms without matching "description".
        let weak = match t {
            "des" | "des-cbc" | "esp-des" => Some("DES"),
            "3des" | "3des-cbc" | "esp-3des" => Some("3DES"),
            "rc4" => Some("RC4"),
            "null" | "esp-null" => Some("NULL"),
            _ if t.starts_with("des-") || t.ends_with("-des") => Some("DES"),
            _ if t.starts_with("3des-") || t.ends_with("-3des") => Some("3DES"),
            _ if t.starts_with("rc4-") || t.ends_with("-rc4") => Some("RC4"),
            _ if t.starts_with("null-") || t.ends_with("-null") => Some("NULL"),
            _ => None,
        };
        if let Some(alg) = weak
            && !found.contains(&alg)
        {
            found.push(alg);
        }
    }
    found
}

pub(super) fn detect_weak_vpn_hashes(tokens: &[String]) -> Vec<&'static str> {
    let mut found = Vec::new();
    for tok in tokens {
        let t = tok.as_str();
        let weak = match t {
            "md5" | "hmac-md5" | "esp-md5-hmac" | "ah-md5-hmac" => Some("MD5"),
            "sha" | "sha1" | "sha-1" | "hmac-sha1" | "hmac-sha-1" | "esp-sha-hmac"
            | "ah-sha-hmac" => Some("SHA-1"),
            _ if t.ends_with("-md5") || t.contains("-md5-") => Some("MD5"),
            _ if t.ends_with("-sha1")
                || t.ends_with("-sha-1")
                || t.contains("-sha1-")
                || t.contains("-sha-1-") =>
            {
                Some("SHA-1")
            }
            _ => None,
        };
        if let Some(alg) = weak
            && !found.contains(&alg)
        {
            found.push(alg);
        }
    }
    found
}

pub(super) fn extract_dh_groups(tokens: &[String]) -> Vec<u16> {
    let mut groups = Vec::new();
    for (idx, tok) in tokens.iter().enumerate() {
        let t = tok.as_str();
        if let Some(num_str) = t.strip_prefix("group")
            && let Ok(g) = num_str.parse::<u16>()
        {
            groups.push(g);
            continue;
        }
        if matches!(t, "group" | "dh-group" | "dhgrp" | "pfs") {
            for next in tokens.iter().skip(idx + 1) {
                if let Ok(g) = next.parse::<u16>() {
                    groups.push(g);
                } else if let Some(num_str) = next.strip_prefix("group")
                    && let Ok(g) = num_str.parse::<u16>()
                {
                    groups.push(g);
                } else {
                    break;
                }
            }
        }
    }
    groups
}

fn normalize_vpn_ciphers(tokens: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for tok in tokens {
        let t = tok.as_str();
        let canonical = match t {
            "des" | "des-cbc" | "esp-des" => Some("des"),
            "3des" | "3des-cbc" | "esp-3des" => Some("3des"),
            "rc4" => Some("rc4"),
            "null" | "esp-null" => Some("null"),
            "aes" | "aes128" | "aes-128" | "aes-cbc-128" | "esp-aes" | "esp-aes-128" => {
                Some("aes-128")
            }
            "aes192" | "aes-192" | "aes-cbc-192" | "esp-aes-192" => Some("aes-192"),
            "aes256" | "aes-256" | "aes-cbc-256" | "esp-aes-256" => Some("aes-256"),
            "aes-gcm" | "aes-gcm-128" | "esp-gcm" | "esp-gcm-128" => Some("aes-128-gcm"),
            "aes-gcm-256" | "aes256-gcm" | "esp-gcm-256" => Some("aes-256-gcm"),
            _ => None,
        };
        if let Some(c) = canonical {
            out.push(c.to_string());
        }
    }
    // Handle two-token Cisco syntax like `encryption aes 256` or `esp-aes 256`.
    for pair in tokens.windows(2) {
        if matches!(pair[0].as_str(), "aes" | "esp-aes")
            && matches!(pair[1].as_str(), "128" | "192" | "256")
        {
            out.retain(|c| c != "aes-128");
            out.push(format!("aes-{}", pair[1]));
        } else if matches!(pair[0].as_str(), "esp-gcm" | "aes-gcm")
            && matches!(pair[1].as_str(), "128" | "256")
        {
            out.retain(|c| c != "aes-128-gcm");
            out.push(format!("aes-{}-gcm", pair[1]));
        }
    }
    out
}

fn normalize_vpn_hashes(tokens: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for tok in tokens {
        let t = tok.as_str();
        let canonical = match t {
            "md5" | "hmac-md5" | "esp-md5-hmac" | "ah-md5-hmac" => Some("md5"),
            "sha" | "sha1" | "sha-1" | "hmac-sha1" | "hmac-sha-1" | "esp-sha-hmac"
            | "ah-sha-hmac" => Some("sha1"),
            "sha256" | "sha-256" | "hmac-sha256" | "esp-sha256-hmac" => Some("sha256"),
            "sha384" | "sha-384" | "hmac-sha384" | "esp-sha384-hmac" => Some("sha384"),
            "sha512" | "sha-512" | "hmac-sha512" | "esp-sha512-hmac" => Some("sha512"),
            _ => None,
        };
        if let Some(h) = canonical {
            out.push(h.to_string());
        }
    }
    out
}

pub(super) fn tokenize_lower(line: &str) -> Vec<String> {
    line.split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

pub(super) fn parse_device_vpn_crypto(lineages: &[Vec<String>]) -> DeviceVpnCrypto {
    let mut summary = DeviceVpnCrypto::default();

    for lineage in lineages {
        let joined = lineage.join(" ");
        let joined_lower = joined.to_ascii_lowercase();
        if !is_vpn_lineage(&joined_lower) {
            continue;
        }
        let header = lineage.first().map_or("", String::as_str).trim();
        let header_tokens = tokenize_lower(header);
        let leaf = lineage.last().map_or("", String::as_str).trim();
        let leaf_tokens = tokenize_lower(leaf);

        // `crypto ipsec transform-set <NAME> <transforms...>`
        if header_tokens.len() >= 4
            && header_tokens[0] == "crypto"
            && header_tokens[1] == "ipsec"
            && header_tokens[2] == "transform-set"
        {
            let ts_name = header
                .split_whitespace()
                .nth(3)
                .unwrap_or_default()
                .to_string();
            let entry = summary.transform_sets.entry(ts_name).or_default();
            let all_tokens = tokenize_lower(&joined);
            entry.ciphers.extend(normalize_vpn_ciphers(&all_tokens));
            entry.hashes.extend(normalize_vpn_hashes(&all_tokens));
            entry.dh_groups.extend(extract_dh_groups(&all_tokens));
            continue;
        }

        // `crypto ipsec profile <NAME>`
        if header_tokens.len() >= 4
            && header_tokens[0] == "crypto"
            && header_tokens[1] == "ipsec"
            && header_tokens[2] == "profile"
        {
            let prof_name = header
                .split_whitespace()
                .nth(3)
                .unwrap_or_default()
                .to_string();
            let entry = summary.ipsec_profiles.entry(prof_name).or_default();
            let raw_leaf_parts: Vec<&str> = leaf.split_whitespace().collect();
            if leaf_tokens.starts_with(&["set".to_string(), "transform-set".to_string()]) {
                for ts in raw_leaf_parts.iter().skip(2) {
                    entry.transform_sets.push((*ts).to_string());
                }
            }
            entry.ciphers.extend(normalize_vpn_ciphers(&leaf_tokens));
            entry.hashes.extend(normalize_vpn_hashes(&leaf_tokens));
            entry.dh_groups.extend(extract_dh_groups(&leaf_tokens));
            continue;
        }

        // Device-level IKEv1 / IKEv2 policies / proposals
        if joined_lower.contains("crypto isakmp") || joined_lower.contains("ike-version 1") {
            summary.device_ike.ike_versions.insert(1);
        } else if joined_lower.contains("crypto ikev2") || joined_lower.contains("ike-version 2") {
            summary.device_ike.ike_versions.insert(2);
        }
        summary
            .device_ike
            .ciphers
            .extend(normalize_vpn_ciphers(&leaf_tokens));
        summary
            .device_ike
            .hashes
            .extend(normalize_vpn_hashes(&leaf_tokens));
        summary
            .device_ike
            .dh_groups
            .extend(extract_dh_groups(&leaf_tokens));
    }

    summary
}

#[allow(clippy::too_many_lines)]
pub(super) fn audit_vpn_device(node: &str, lineages: &[Vec<String>], out: &mut Vec<CryptoFinding>) {
    let mut flagged_ikev1_resources = BTreeSet::new();

    for lineage in lineages {
        let joined = lineage.join(" ");
        let joined_lower = joined.to_ascii_lowercase();

        if is_macsec_lineage(&joined_lower) {
            audit_macsec_lineage(node, lineage, &joined_lower, out);
            continue;
        }
        if !is_vpn_lineage(&joined_lower) {
            continue;
        }

        let resource = extract_vpn_resource(lineage);
        let leaf = lineage.last().map_or("", String::as_str);
        let tokens = tokenize_lower(leaf);

        // IKEv1 detection
        let is_ikev1 = joined_lower.contains("crypto isakmp")
            || joined_lower.contains("ike-version 1")
            || joined_lower.contains("version v1-only")
            || joined_lower.contains("key-exchange ikev1");
        if is_ikev1 && flagged_ikev1_resources.insert(resource.clone()) {
            push_finding(
                out,
                node,
                "vpn",
                resource.clone(),
                CryptoFindingKind::IkeV1Enabled,
                FindingSeverity::High,
                format!("legacy IKEv1/ISAKMP configuration detected in '{resource}'"),
                &ALL_PROFILES,
                "Migrate IKEv1 to IKEv2 with AES-256-GCM, SHA-384, DH group 20/21, and post-quantum PPK",
            );
        }

        // Weak ciphers
        for cipher in detect_weak_vpn_ciphers(&tokens) {
            let sev = if matches!(cipher, "DES" | "NULL" | "RC4") {
                FindingSeverity::Critical
            } else {
                FindingSeverity::High
            };
            push_finding(
                out,
                node,
                "vpn",
                resource.clone(),
                CryptoFindingKind::WeakVpnCipher,
                sev,
                format!("deprecated VPN cipher {cipher} configured in '{leaf}'"),
                &ALL_PROFILES,
                "Upgrade VPN encryption to AES-256-GCM (or AES-256-CBC with SHA-384) under IKEv2",
            );
        }

        // Weak hashes
        for hash in detect_weak_vpn_hashes(&tokens) {
            let sev = if hash == "MD5" {
                FindingSeverity::Critical
            } else {
                FindingSeverity::High
            };
            push_finding(
                out,
                node,
                "vpn",
                resource.clone(),
                CryptoFindingKind::WeakVpnHash,
                sev,
                format!("deprecated VPN integrity hash {hash} configured in '{leaf}'"),
                &ALL_PROFILES,
                "Upgrade VPN integrity/PRF to SHA-256 or SHA-384 (or AEAD AES-256-GCM)",
            );
        }

        // Weak DH groups (1, 2, 5, 14)
        for group in extract_dh_groups(&tokens) {
            match group {
                1 | 2 | 5 => {
                    push_finding(
                        out,
                        node,
                        "vpn",
                        resource.clone(),
                        CryptoFindingKind::WeakDhGroup,
                        FindingSeverity::High,
                        format!("weak Diffie-Hellman group {group} configured in '{leaf}'"),
                        &ALL_PROFILES,
                        "Upgrade IKE/IPsec PFS DH group to ECC group 19/20/21 (ECP-256/384/521) or hybrid PPK",
                    );
                }
                14 => {
                    push_finding(
                        out,
                        node,
                        "vpn",
                        resource.clone(),
                        CryptoFindingKind::WeakDhGroup,
                        FindingSeverity::Medium,
                        format!(
                            "legacy 2048-bit MODP Diffie-Hellman group 14 configured in '{leaf}'"
                        ),
                        &MODERN_CRYPTO_PROFILES,
                        "Upgrade DH group 14 to ECC DH group 20/21 (ECP-384/521) with IKEv2 PPK for CNSA 2.0",
                    );
                }
                _ => {}
            }
        }
    }
}

fn audit_macsec_lineage(
    node: &str,
    lineage: &[String],
    joined_lower: &str,
    out: &mut Vec<CryptoFinding>,
) {
    let resource = extract_vpn_resource(lineage);
    let leaf = lineage.last().map_or("", String::as_str);
    if joined_lower.contains("cleartext")
        || joined_lower.contains("integrity-only")
        || joined_lower.contains("cipher-suite null")
    {
        push_finding(
            out,
            node,
            "vpn",
            resource,
            CryptoFindingKind::WeakMacsecCipher,
            FindingSeverity::High,
            format!("MACsec policy disables confidentiality encryption in '{leaf}'"),
            &ALL_PROFILES,
            "Enable MACsec GCM-AES-256 (or GCM-AES-XPN-256) with confidentiality offset 0",
        );
    } else if joined_lower.contains("gcm-aes-128") || joined_lower.contains("gcm-aes-xpn-128") {
        push_finding(
            out,
            node,
            "vpn",
            resource,
            CryptoFindingKind::WeakMacsecCipher,
            FindingSeverity::Low,
            format!(
                "MACsec 128-bit cipher suite configured in '{leaf}' (below CNSA 2.0 256-bit baseline)"
            ),
            &[CryptoComplianceProfile::Cnsa2Pqc],
            "Upgrade MACsec cipher suite to GCM-AES-256 or GCM-AES-XPN-256 for CNSA 2.0 compliance",
        );
    }
}

pub(super) struct IpsecEndpoint<'a> {
    pub(super) node: &'a str,
    pub(super) iface: &'a str,
    pub(super) source_ip: IpAddr,
    pub(super) dest_ip: IpAddr,
    pub(super) profile: Option<&'a str>,
}

pub(super) fn collect_ipsec_endpoints(snapshot: &NetworkSnapshot) -> Vec<IpsecEndpoint<'_>> {
    let mut endpoints = Vec::new();
    for (node, dev) in snapshot.devices() {
        for (iface_name, iface) in &dev.neutral.interfaces {
            let Some(tun) = iface
                .tunnel
                .as_deref()
                .filter(|t| TunnelConfig::is_ipsec(t))
            else {
                continue;
            };
            let (Some(src), Some(dst)) = (tun.source_ip, tun.destination_ip) else {
                continue;
            };
            endpoints.push(IpsecEndpoint {
                node: node.as_str(),
                iface: iface_name.as_str(),
                source_ip: src,
                dest_ip: dst,
                profile: tun.ipsec_profile.as_deref(),
            });
        }
    }
    endpoints
}

#[allow(clippy::too_many_lines)]
pub(super) fn audit_vpn_peer_symmetry(
    snapshot: &NetworkSnapshot,
    node_filter: &[String],
    vpn_summaries: &BTreeMap<String, DeviceVpnCrypto>,
    out: &mut Vec<CryptoFinding>,
) {
    let endpoints = collect_ipsec_endpoints(snapshot);
    let mut checked_pairs: BTreeSet<(String, String, String, String)> = BTreeSet::new();

    for a in &endpoints {
        for b in &endpoints {
            if a.node == b.node {
                continue;
            }
            if a.source_ip != b.dest_ip || a.dest_ip != b.source_ip {
                continue;
            }
            let key = if (a.node, a.iface) <= (b.node, b.iface) {
                (
                    a.node.to_string(),
                    a.iface.to_string(),
                    b.node.to_string(),
                    b.iface.to_string(),
                )
            } else {
                (
                    b.node.to_string(),
                    b.iface.to_string(),
                    a.node.to_string(),
                    a.iface.to_string(),
                )
            };
            if !checked_pairs.insert(key) {
                continue;
            }

            let Some(sum_a) = vpn_summaries.get(a.node) else {
                continue;
            };
            let Some(sum_b) = vpn_summaries.get(b.node) else {
                continue;
            };
            let eff_a = sum_a.effective_for_profile(a.profile);
            let eff_b = sum_b.effective_for_profile(b.profile);

            let mut mismatches = Vec::new();
            if !eff_a.ike_versions.is_empty()
                && !eff_b.ike_versions.is_empty()
                && eff_a.ike_versions.is_disjoint(&eff_b.ike_versions)
            {
                mismatches.push(format!(
                    "IKE version ({:?} vs {:?})",
                    eff_a.ike_versions, eff_b.ike_versions
                ));
            }
            if !eff_a.ciphers.is_empty()
                && !eff_b.ciphers.is_empty()
                && eff_a.ciphers.is_disjoint(&eff_b.ciphers)
            {
                mismatches.push(format!(
                    "cipher ({:?} vs {:?})",
                    eff_a.ciphers, eff_b.ciphers
                ));
            }
            if !eff_a.hashes.is_empty()
                && !eff_b.hashes.is_empty()
                && eff_a.hashes.is_disjoint(&eff_b.hashes)
            {
                mismatches.push(format!("hash ({:?} vs {:?})", eff_a.hashes, eff_b.hashes));
            }
            if !eff_a.dh_groups.is_empty()
                && !eff_b.dh_groups.is_empty()
                && eff_a.dh_groups.is_disjoint(&eff_b.dh_groups)
            {
                mismatches.push(format!(
                    "DH group ({:?} vs {:?})",
                    eff_a.dh_groups, eff_b.dh_groups
                ));
            }

            if !mismatches.is_empty() {
                let reason = mismatches.join(", ");
                if hier_config_questions_core::dsl::matches_filter(node_filter, a.node) {
                    push_finding(
                        out,
                        a.node,
                        "vpn",
                        a.iface,
                        CryptoFindingKind::AsymmetricVpnTransform,
                        FindingSeverity::High,
                        format!(
                            "asymmetric IPsec/IKE transform mismatch with peer {}[{}]: {reason}",
                            b.node, b.iface
                        ),
                        &ALL_PROFILES,
                        "Align both IPsec tunnel peers on identical IKEv2 AES-256-GCM, SHA-384, and DH group 20/21 proposals",
                    );
                }
                if hier_config_questions_core::dsl::matches_filter(node_filter, b.node) {
                    push_finding(
                        out,
                        b.node,
                        "vpn",
                        b.iface,
                        CryptoFindingKind::AsymmetricVpnTransform,
                        FindingSeverity::High,
                        format!(
                            "asymmetric IPsec/IKE transform mismatch with peer {}[{}]: {reason}",
                            a.node, a.iface
                        ),
                        &ALL_PROFILES,
                        "Align both IPsec tunnel peers on identical IKEv2 AES-256-GCM, SHA-384, and DH group 20/21 proposals",
                    );
                }
            }
        }
    }
}

// ===========================================================================
// 2. Management Plane Auditor (SSH, Telnet, HTTP, SNMPv1/v2c/v3, TLS)
// ===========================================================================

fn is_weak_ssh_cipher(alg: &str) -> bool {
    let lower = alg.to_ascii_lowercase();
    lower.contains("3des")
        || lower.contains("des")
        || lower.contains("arcfour")
        || lower.contains("rc4")
        || lower.contains("blowfish")
        || lower.contains("cast128")
        || lower == "none"
        || lower.ends_with("-cbc")
}

fn is_weak_ssh_kex(alg: &str) -> bool {
    let lower = alg.to_ascii_lowercase();
    lower.contains("sha1") || lower.contains("group1-") || lower.contains("group14-sha1")
}

fn is_weak_ssh_mac(alg: &str) -> bool {
    let lower = alg.to_ascii_lowercase();
    lower.contains("md5") || lower.contains("sha1") || lower.contains("umac-64") || lower == "none"
}

fn is_weak_ssh_hostkey(alg: &str) -> bool {
    let lower = alg.to_ascii_lowercase();
    lower == "ssh-dss" || lower == "ssh-rsa"
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn audit_management_device(
    node: &str,
    dev: &NeutralDeviceConfig,
    out: &mut Vec<CryptoFinding>,
) {
    let mgmt = dev.neutral.effective_management();

    // SSH version & algorithms
    if let Some(ssh) = &mgmt.access.ssh {
        if ssh.enabled && ssh.version.is_some_and(|v| v < 2) {
            push_finding(
                out,
                node,
                "management",
                "ssh",
                CryptoFindingKind::SshV1Enabled,
                FindingSeverity::Critical,
                format!(
                    "SSHv{} is enabled (vulnerable to protocol downgrade and MITM)",
                    ssh.version.unwrap_or(1)
                ),
                &ALL_PROFILES,
                "Enforce SSHv2 only (`ip ssh version 2`) with AEAD ciphers and SHA-2 KEX/MACs",
            );
        }
        for cipher in &ssh.ciphers {
            if is_weak_ssh_cipher(cipher) {
                push_finding(
                    out,
                    node,
                    "management",
                    "ssh:cipher",
                    CryptoFindingKind::WeakSshAlgorithm,
                    FindingSeverity::High,
                    format!("weak SSH cipher '{cipher}' is permitted"),
                    &ALL_PROFILES,
                    "Restrict SSH ciphers to aes256-gcm@openssh.com, aes128-gcm@openssh.com, or aes256-ctr",
                );
            }
        }
        for kex in &ssh.kex {
            if is_weak_ssh_kex(kex) {
                push_finding(
                    out,
                    node,
                    "management",
                    "ssh:kex",
                    CryptoFindingKind::WeakSshAlgorithm,
                    FindingSeverity::High,
                    format!("weak SSH key-exchange algorithm '{kex}' is permitted"),
                    &ALL_PROFILES,
                    "Restrict SSH KEX to curve25519-sha256, ecdh-sha2-nistp384, or diffie-hellman-group16-sha512",
                );
            }
        }
        for mac in &ssh.macs {
            if is_weak_ssh_mac(mac) {
                push_finding(
                    out,
                    node,
                    "management",
                    "ssh:mac",
                    CryptoFindingKind::WeakSshAlgorithm,
                    FindingSeverity::High,
                    format!("weak SSH MAC algorithm '{mac}' is permitted"),
                    &ALL_PROFILES,
                    "Restrict SSH MACs to hmac-sha2-256-etm@openssh.com or hmac-sha2-512-etm@openssh.com",
                );
            }
        }
        for hostkey in &ssh.hostkey_algorithms {
            if is_weak_ssh_hostkey(hostkey) {
                push_finding(
                    out,
                    node,
                    "management",
                    "ssh:hostkey",
                    CryptoFindingKind::WeakSshAlgorithm,
                    FindingSeverity::High,
                    format!("weak SSH hostkey algorithm '{hostkey}' is permitted"),
                    &ALL_PROFILES,
                    "Restrict SSH hostkeys to ssh-ed25519, ecdsa-sha2-nistp384, or rsa-sha2-512",
                );
            }
        }
    }

    // Telnet on VTY lines or global telnet daemon
    for vty in &mgmt.access.vty_lines {
        if vty
            .transport_input
            .iter()
            .any(|t| t.eq_ignore_ascii_case("telnet") || t.eq_ignore_ascii_case("all"))
        {
            push_finding(
                out,
                node,
                "management",
                format!("vty:{}", vty.name),
                CryptoFindingKind::CleartextManagementProtocol,
                FindingSeverity::Critical,
                format!(
                    "cleartext Telnet transport is permitted on line '{}'",
                    vty.name
                ),
                &ALL_PROFILES,
                "Disable Telnet and enforce `transport input ssh` on all VTY lines",
            );
        }
    }
    if mgmt.access.telnet_listen_mode.is_some() {
        push_finding(
            out,
            node,
            "management",
            "telnet",
            CryptoFindingKind::CleartextManagementProtocol,
            FindingSeverity::Critical,
            "cleartext Telnet daemon is enabled",
            &ALL_PROFILES,
            "Disable Telnet server and manage exclusively over SSHv2",
        );
    }

    // Cleartext HTTP management API / web UI
    for api in &mgmt.access.apis {
        if api.enabled && api.kind == ManagementApiKind::Http {
            push_finding(
                out,
                node,
                "management",
                "api:http",
                CryptoFindingKind::CleartextManagementProtocol,
                FindingSeverity::High,
                "cleartext HTTP management API is enabled",
                &ALL_PROFILES,
                "Disable HTTP management API and require HTTPS with TLS 1.2+/1.3",
            );
        }
    }
    if mgmt.access.web_listen_mode.is_some() && !mgmt.access.web_ssl {
        push_finding(
            out,
            node,
            "management",
            "web-management",
            CryptoFindingKind::CleartextManagementProtocol,
            FindingSeverity::High,
            "cleartext web-management UI is enabled without SSL/TLS",
            &ALL_PROFILES,
            "Enable TLS (`web-management ssl`) or disable the web management server",
        );
    }

    // SNMPv1/v2c communities and trap hosts
    let snmp = &mgmt.observability.snmp;
    for (idx, comm) in snmp.communities.iter().enumerate() {
        let is_rw = comm.access_mode.eq_ignore_ascii_case("rw");
        let sev = if is_rw {
            FindingSeverity::Critical
        } else {
            FindingSeverity::High
        };
        push_finding(
            out,
            node,
            "management",
            format!("snmp:community:{idx}"),
            CryptoFindingKind::WeakSnmpVersion,
            sev,
            format!(
                "legacy SNMPv1/v2c community configured with '{}' access (unencrypted community string)",
                comm.access_mode
            ),
            &ALL_PROFILES,
            "Remove SNMPv1/v2c communities and migrate to SNMPv3 authPriv (SHA-256 + AES-256)",
        );
    }
    for trap in &snmp.trap_hosts {
        let ver = trap.version.trim().to_ascii_lowercase();
        if matches!(ver.as_str(), "1" | "v1" | "2" | "2c" | "v2c") {
            push_finding(
                out,
                node,
                "management",
                format!("snmp:trap:{}", trap.host),
                CryptoFindingKind::WeakSnmpVersion,
                FindingSeverity::High,
                format!(
                    "SNMP trap host '{}' uses legacy unencrypted SNMP version '{}'",
                    trap.host, trap.version
                ),
                &ALL_PROFILES,
                "Migrate SNMP trap destinations to SNMPv3 authPriv (SHA-256 + AES-128/256)",
            );
        }
    }

    // SNMPv3 groups & users
    for group in &snmp.v3_groups {
        match group.security_level {
            SnmpV3SecurityLevel::NoAuthNoPriv => {
                push_finding(
                    out,
                    node,
                    "management",
                    format!("snmp:v3_group:{}", group.name),
                    CryptoFindingKind::WeakSnmpV3Crypto,
                    FindingSeverity::Critical,
                    format!(
                        "SNMPv3 group '{}' uses noAuthNoPriv (no authentication or encryption)",
                        group.name
                    ),
                    &ALL_PROFILES,
                    "Upgrade SNMPv3 group security level to authPriv with SHA-256 and AES-128/256",
                );
            }
            SnmpV3SecurityLevel::AuthNoPriv => {
                push_finding(
                    out,
                    node,
                    "management",
                    format!("snmp:v3_group:{}", group.name),
                    CryptoFindingKind::WeakSnmpV3Crypto,
                    FindingSeverity::High,
                    format!(
                        "SNMPv3 group '{}' uses authNoPriv (unencrypted SNMP payload)",
                        group.name
                    ),
                    &ALL_PROFILES,
                    "Upgrade SNMPv3 group security level to authPriv with AES-128/256 privacy",
                );
            }
            SnmpV3SecurityLevel::AuthPriv => {}
        }
    }
    for user in &snmp.v3_users {
        let auth_lower = user
            .auth_protocol
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if auth_lower.is_empty() || auth_lower == "none" {
            push_finding(
                out,
                node,
                "management",
                format!("snmp:v3_user:{}", user.username),
                CryptoFindingKind::WeakSnmpV3Crypto,
                FindingSeverity::Critical,
                format!(
                    "SNMPv3 user '{}' has no authentication protocol (noAuthNoPriv)",
                    user.username
                ),
                &ALL_PROFILES,
                "Configure SNMPv3 user with authPriv using SHA-256/SHA-384 and AES-128/256",
            );
        } else if auth_lower.contains("md5") {
            push_finding(
                out,
                node,
                "management",
                format!("snmp:v3_user:{}", user.username),
                CryptoFindingKind::WeakSnmpV3Crypto,
                FindingSeverity::High,
                format!(
                    "SNMPv3 user '{}' uses weak MD5 authentication",
                    user.username
                ),
                &ALL_PROFILES,
                "Upgrade SNMPv3 user authentication protocol from MD5 to SHA-256 or SHA-384",
            );
        } else if matches!(auth_lower.as_str(), "sha" | "sha1" | "sha-1" | "hmac-sha1") {
            push_finding(
                out,
                node,
                "management",
                format!("snmp:v3_user:{}", user.username),
                CryptoFindingKind::WeakSnmpV3Crypto,
                FindingSeverity::Medium,
                format!(
                    "SNMPv3 user '{}' uses deprecated SHA-1 authentication",
                    user.username
                ),
                &MODERN_CRYPTO_PROFILES,
                "Upgrade SNMPv3 user authentication protocol from SHA-1 to SHA-256 or SHA-384",
            );
        }

        let priv_lower = user
            .priv_protocol
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if priv_lower.is_empty() || priv_lower == "none" {
            push_finding(
                out,
                node,
                "management",
                format!("snmp:v3_user:{}", user.username),
                CryptoFindingKind::WeakSnmpV3Crypto,
                FindingSeverity::High,
                format!(
                    "SNMPv3 user '{}' has no privacy encryption protocol",
                    user.username
                ),
                &ALL_PROFILES,
                "Enable AES-128 or AES-256 privacy encryption on the SNMPv3 user",
            );
        } else if priv_lower.contains("des") {
            push_finding(
                out,
                node,
                "management",
                format!("snmp:v3_user:{}", user.username),
                CryptoFindingKind::WeakSnmpV3Crypto,
                FindingSeverity::High,
                format!(
                    "SNMPv3 user '{}' uses deprecated '{}' privacy cipher",
                    user.username,
                    user.priv_protocol.as_deref().unwrap_or("des")
                ),
                &ALL_PROFILES,
                "Upgrade SNMPv3 user privacy cipher from DES/3DES to AES-128 or AES-256",
            );
        }
    }

    // TLS / SSL profiles
    if let Some(pki) = &mgmt.pki {
        for ssl in &pki.ssl_profiles {
            for ver in &ssl.tls_versions {
                let v = ver.trim().to_ascii_lowercase();
                if matches!(
                    v.as_str(),
                    "1.0"
                        | "1.1"
                        | "tls1.0"
                        | "tls1.1"
                        | "tlsv1"
                        | "tlsv1.0"
                        | "tlsv1.1"
                        | "ssl3"
                        | "sslv3"
                        | "sslv2"
                ) {
                    push_finding(
                        out,
                        node,
                        "management",
                        format!("tls:{}", ssl.name),
                        CryptoFindingKind::WeakTlsConfig,
                        FindingSeverity::High,
                        format!(
                            "TLS/SSL profile '{}' permits deprecated protocol version '{ver}'",
                            ssl.name
                        ),
                        &ALL_PROFILES,
                        "Restrict TLS profile to TLS 1.2 and TLS 1.3 with AEAD cipher suites",
                    );
                }
            }
            if let Some(ciphers) = &ssl.cipher_list {
                let upper = ciphers.to_ascii_uppercase();
                for weak in ["RC4", "3DES", "DES-CBC", "MD5", "NULL", "EXPORT"] {
                    if upper.contains(weak) {
                        push_finding(
                            out,
                            node,
                            "management",
                            format!("tls:{}", ssl.name),
                            CryptoFindingKind::WeakTlsConfig,
                            FindingSeverity::High,
                            format!(
                                "TLS/SSL profile '{}' cipher list permits weak cipher '{weak}'",
                                ssl.name
                            ),
                            &ALL_PROFILES,
                            "Remove legacy ciphers and enforce TLS_AES_256_GCM_SHA384 / ECDHE-ECDSA-AES256-GCM-SHA384",
                        );
                    }
                }
            }
        }
    }
}

// ===========================================================================
// 3. Routing & FHRP Authentication Auditor
// ===========================================================================

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn audit_routing_and_fhrp_device(
    node: &str,
    dev: &NeutralDeviceConfig,
    lineages: &[Vec<String>],
    out: &mut Vec<CryptoFinding>,
) {
    let residual_joined: Vec<String> = lineages
        .iter()
        .map(|l| l.join(" ").to_ascii_lowercase())
        .collect();

    // BGP: missing auth vs. TCP MD5 (vs. TCP-AO)
    for bgp in &dev.neutral.routing.bgp_processes {
        for raw_nbr in bgp.neighbors.values() {
            let nbr = bgp.effective_neighbor(raw_nbr);
            if !nbr.is_enabled() {
                continue;
            }
            let peer_str = nbr.peer_ip.to_string();
            let has_tcp_ao = residual_joined.iter().any(|l| {
                l.contains(&peer_str)
                    && (l.contains(" ao ")
                        || l.ends_with(" ao")
                        || l.contains("tcp-ao")
                        || l.contains("tcp_ao"))
            });
            if has_tcp_ao {
                continue;
            }
            let is_ebgp = nbr.remote_as.is_some_and(|ras| ras != bgp.local_as);
            if nbr.password.is_none() {
                let sev = if is_ebgp {
                    FindingSeverity::High
                } else {
                    FindingSeverity::Medium
                };
                push_finding(
                    out,
                    node,
                    "routing",
                    format!("bgp:{peer_str}"),
                    CryptoFindingKind::MissingRoutingAuth,
                    sev,
                    format!(
                        "{} BGP neighbor {peer_str} (VRF '{}') has no session authentication",
                        if is_ebgp { "eBGP" } else { "iBGP" },
                        bgp.vrf
                    ),
                    &ALL_PROFILES,
                    "Configure BGP TCP-AO (RFC 5925) with HMAC-SHA-256 or AES-128-CMAC authentication",
                );
            } else {
                // Modeled BGP `password` corresponds to TCP MD5 (RFC 2385).
                push_finding(
                    out,
                    node,
                    "routing",
                    format!("bgp:{peer_str}"),
                    CryptoFindingKind::WeakRoutingAuth,
                    FindingSeverity::Medium,
                    format!(
                        "BGP neighbor {peer_str} (VRF '{}') uses legacy TCP MD5 instead of TCP-AO",
                        bgp.vrf
                    ),
                    &MODERN_CRYPTO_PROFILES,
                    "Migrate BGP session authentication from TCP MD5 (RFC 2385) to TCP-AO (RFC 5925) with HMAC-SHA-256",
                );
            }
        }
    }

    // OSPF authentication
    let mut ospf_has_strong_auth = false;
    let mut ospf_has_any_auth = false;
    for line in &residual_joined {
        if !line.contains("ospf") || !line.contains("auth") {
            continue;
        }
        ospf_has_any_auth = true;
        if line.contains("key-chain")
            || line.contains("hmac-sha")
            || line.contains("sha-256")
            || line.contains("sha256")
        {
            ospf_has_strong_auth = true;
        } else if line.contains("message-digest") || line.contains("md5") {
            push_finding(
                out,
                node,
                "routing",
                "ospf",
                CryptoFindingKind::WeakRoutingAuth,
                FindingSeverity::Medium,
                format!("OSPF uses deprecated MD5 message-digest authentication ('{line}')"),
                &MODERN_CRYPTO_PROFILES,
                "Upgrade OSPF authentication to HMAC-SHA-256 key-chain (RFC 5709)",
            );
        } else if line.contains("authentication-key")
            || line.contains("authentication simple")
            || line.ends_with("authentication")
        {
            push_finding(
                out,
                node,
                "routing",
                "ospf",
                CryptoFindingKind::WeakRoutingAuth,
                FindingSeverity::High,
                format!("OSPF uses cleartext authentication ('{line}')"),
                &ALL_PROFILES,
                "Replace cleartext OSPF authentication with HMAC-SHA-256 key-chain (RFC 5709)",
            );
        }
    }
    if !dev.neutral.routing.ospf_processes.is_empty() && !ospf_has_any_auth && !ospf_has_strong_auth
    {
        for ospf in &dev.neutral.routing.ospf_processes {
            push_finding(
                out,
                node,
                "routing",
                format!("ospf:{}", ospf.process_id),
                CryptoFindingKind::MissingRoutingAuth,
                FindingSeverity::Medium,
                format!(
                    "OSPF process '{}' (VRF '{}') has no interface or area authentication configured",
                    ospf.process_id, ospf.vrf
                ),
                &ALL_PROFILES,
                "Enable OSPF HMAC-SHA-256 key-chain authentication (RFC 5709) on active interfaces/areas",
            );
        }
    }

    // IS-IS authentication
    let isis_residual_has_auth = residual_joined
        .iter()
        .any(|l| l.contains("isis") && l.contains("auth"));
    for line in &residual_joined {
        if !line.contains("isis") || !line.contains("auth") {
            continue;
        }
        if line.contains("md5") {
            push_finding(
                out,
                node,
                "routing",
                "isis",
                CryptoFindingKind::WeakRoutingAuth,
                FindingSeverity::Medium,
                format!("IS-IS uses deprecated MD5 authentication ('{line}')"),
                &MODERN_CRYPTO_PROFILES,
                "Upgrade IS-IS authentication to HMAC-SHA-256 key-chain (RFC 5310)",
            );
        } else if line.contains("mode text") || line.contains("simple") {
            push_finding(
                out,
                node,
                "routing",
                "isis",
                CryptoFindingKind::WeakRoutingAuth,
                FindingSeverity::High,
                format!("IS-IS uses cleartext authentication ('{line}')"),
                &ALL_PROFILES,
                "Replace cleartext IS-IS authentication with HMAC-SHA-256 key-chain (RFC 5310)",
            );
        }
    }
    let mut isis_iface_checked = false;
    for (iface_name, iface) in &dev.neutral.interfaces {
        if let Some(isis_if) = iface.protocols.as_deref().and_then(|p| p.isis.as_ref()) {
            isis_iface_checked = true;
            if isis_if.authentication_key.is_none() && !isis_residual_has_auth {
                push_finding(
                    out,
                    node,
                    "routing",
                    format!("isis:{iface_name}"),
                    CryptoFindingKind::MissingRoutingAuth,
                    FindingSeverity::Medium,
                    format!("IS-IS interface '{iface_name}' has no authentication key configured"),
                    &ALL_PROFILES,
                    "Configure IS-IS HMAC-SHA-256 key-chain authentication (RFC 5310)",
                );
            }
        }
    }
    if !isis_iface_checked
        && !dev.neutral.routing.isis_processes.is_empty()
        && !isis_residual_has_auth
    {
        for isis in &dev.neutral.routing.isis_processes {
            push_finding(
                out,
                node,
                "routing",
                format!("isis:{}", isis.tag),
                CryptoFindingKind::MissingRoutingAuth,
                FindingSeverity::Medium,
                format!(
                    "IS-IS process '{}' has no authentication configured",
                    isis.tag
                ),
                &ALL_PROFILES,
                "Configure IS-IS HMAC-SHA-256 key-chain authentication (RFC 5310)",
            );
        }
    }

    // EIGRP authentication
    let mut eigrp_has_auth = false;
    for line in &residual_joined {
        if !line.contains("eigrp") || !line.contains("auth") {
            continue;
        }
        eigrp_has_auth = true;
        if line.contains("md5") {
            push_finding(
                out,
                node,
                "routing",
                "eigrp",
                CryptoFindingKind::WeakRoutingAuth,
                FindingSeverity::Medium,
                format!("EIGRP uses deprecated MD5 authentication ('{line}')"),
                &MODERN_CRYPTO_PROFILES,
                "Upgrade EIGRP authentication mode from MD5 to HMAC-SHA-256",
            );
        }
    }
    if !dev.neutral.routing.eigrp_processes.is_empty() && !eigrp_has_auth {
        for eigrp in &dev.neutral.routing.eigrp_processes {
            push_finding(
                out,
                node,
                "routing",
                format!("eigrp:{}", eigrp.asn),
                CryptoFindingKind::MissingRoutingAuth,
                FindingSeverity::Medium,
                format!(
                    "EIGRP AS {} has no neighbor authentication configured",
                    eigrp.asn
                ),
                &ALL_PROFILES,
                "Configure EIGRP HMAC-SHA-256 authentication on active interfaces",
            );
        }
    }

    // FHRP (HSRP / VRRP) authentication
    for (iface_name, iface) in &dev.neutral.interfaces {
        for group in iface.fhrp_groups() {
            if group.protocol == FhrpProtocol::ActiveGateway {
                continue;
            }
            let res = format!(
                "{}:{}:{}",
                group.protocol.as_str(),
                iface_name,
                group.group_id
            );
            if group.auth.is_none() {
                push_finding(
                    out,
                    node,
                    "fhrp",
                    res,
                    CryptoFindingKind::MissingFhrpAuth,
                    FindingSeverity::Medium,
                    format!(
                        "{} group {} on '{iface_name}' has no authentication configured",
                        group.protocol.as_str().to_ascii_uppercase(),
                        group.group_id
                    ),
                    &ALL_PROFILES,
                    "Configure FHRP authentication (key-chain with SHA-256 for HSRP or IPsec AH for VRRPv3)",
                );
            } else {
                let iface_lower = iface_name.to_ascii_lowercase();
                let has_md5 = residual_joined.iter().any(|l| {
                    l.contains(&iface_lower)
                        && (l.contains("standby") || l.contains("vrrp"))
                        && l.contains("md5")
                });
                let has_keychain = residual_joined.iter().any(|l| {
                    l.contains(&iface_lower)
                        && (l.contains("standby") || l.contains("vrrp"))
                        && l.contains("key-chain")
                });
                if has_md5 {
                    push_finding(
                        out,
                        node,
                        "fhrp",
                        res,
                        CryptoFindingKind::WeakFhrpAuth,
                        FindingSeverity::Medium,
                        format!(
                            "{} group {} on '{iface_name}' uses weak MD5 authentication",
                            group.protocol.as_str().to_ascii_uppercase(),
                            group.group_id
                        ),
                        &MODERN_CRYPTO_PROFILES,
                        "Upgrade FHRP authentication from MD5 to SHA-256 key-chain or IPsec AH",
                    );
                } else if !has_keychain {
                    // Plaintext HSRP/VRRP string authentication when not using key-chain.
                    push_finding(
                        out,
                        node,
                        "fhrp",
                        res,
                        CryptoFindingKind::WeakFhrpAuth,
                        FindingSeverity::High,
                        format!(
                            "{} group {} on '{iface_name}' uses cleartext/legacy authentication",
                            group.protocol.as_str().to_ascii_uppercase(),
                            group.group_id
                        ),
                        &ALL_PROFILES,
                        "Replace cleartext FHRP authentication with SHA-256 key-chain or IPsec AH",
                    );
                }
            }
        }
    }
}
