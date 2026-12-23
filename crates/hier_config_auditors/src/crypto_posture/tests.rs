use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    BgpNeighbor, BgpProcess, EigrpProcess, FhrpProtocol, FirstHopRedundancyGroup,
    IsisInterfaceConfig, LineAccessConfig, ManagementApiConfig, ManagementApiKind,
    ManagementConfig, OspfProcess, PkiConfig, PkiTrustpoint, ResidualConfig, SecretValue,
    SnmpCommunity, SnmpV3Group, SnmpV3SecurityLevel, SnmpV3User, SshServiceConfig, TlsSslProfile,
    TunnelConfig, TunnelMode,
};
use hier_config_questions_core::test_support::{add_v4_iface, dev, v4_ip};
use hier_config_topology::NetworkSnapshot;

use crate::resiliency_security::FindingSeverity;

use super::x509::*;
use super::*;

fn residual_from_cli(lines: &str) -> ResidualConfig {
    let tree = Tree::from_str(Platform::CiscoIos, lines).expect("parse synthetic CLI tree");
    ResidualConfig {
        source_platform: Some(Platform::CiscoIos),
        tree: Box::new(tree),
        dormant_roots: BTreeSet::new(),
    }
}

// -----------------------------------------------------------------------
// Synthetic ASN.1 DER X.509 Certificate Builder (zero real certs)
// -----------------------------------------------------------------------

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else {
        out.push(0x82);
        #[allow(clippy::cast_possible_truncation)]
        out.push((len >> 8) as u8);
        #[allow(clippy::cast_possible_truncation)]
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let first = u8::try_from(arcs[0] * 40 + arcs[1]).expect("valid OID prefix");
    let mut body = vec![first];
    for &arc in &arcs[2..] {
        let mut buf = Vec::new();
        let mut v = arc;
        buf.push((v & 0x7F) as u8);
        v >>= 7;
        while v > 0 {
            buf.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        buf.reverse();
        body.extend_from_slice(&buf);
    }
    der_tlv(0x06, &body)
}

fn der_cn(cn: &str) -> Vec<u8> {
    let atv = der_seq(&[der_oid(&[2, 5, 4, 3]), der_tlv(0x0C, cn.as_bytes())]);
    let rdn = der_tlv(0x31, &atv);
    der_seq(&[rdn])
}

fn der_rsa_spki(modulus_bits: usize) -> Vec<u8> {
    let byte_len = modulus_bits / 8;
    // Leading 0x00 sign byte + MSB 0x80 so exact bit length == modulus_bits.
    let mut mod_bytes = vec![0x00, 0x80];
    mod_bytes.resize(byte_len + 1, 0x55);
    let rsa_pub = der_seq(&[
        der_tlv(0x02, &mod_bytes),
        der_tlv(0x02, &[0x01, 0x00, 0x01]),
    ]);
    let mut bit_str = vec![0x00]; // 0 unused bits
    bit_str.extend_from_slice(&rsa_pub);
    let alg_id = der_seq(&[der_oid(&[1, 2, 840, 113_549, 1, 1, 1]), der_tlv(0x05, &[])]);
    der_seq(&[alg_id, der_tlv(0x03, &bit_str)])
}

fn synthetic_cert_der(
    cn: &str,
    not_before_utc: &str,
    not_after_utc: &str,
    sig_oid: &[u32],
    rsa_bits: usize,
) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
    let serial = der_tlv(0x02, &[0x01]);
    let sig_alg = der_seq(&[der_oid(sig_oid), der_tlv(0x05, &[])]);
    let issuer = der_cn("Synthetic-Test-CA");
    let validity = der_seq(&[
        der_tlv(0x17, not_before_utc.as_bytes()),
        der_tlv(0x17, not_after_utc.as_bytes()),
    ]);
    let subject = der_cn(cn);
    let spki = der_rsa_spki(rsa_bits);
    let tbs = der_seq(&[
        version,
        serial,
        sig_alg.clone(),
        issuer,
        validity,
        subject,
        spki,
    ]);
    let sig_val = der_tlv(0x03, &[0x00, 0xAA, 0xBB]);
    der_seq(&[tbs, sig_alg, sig_val])
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn synthetic_cert_pem(
    cn: &str,
    not_before_utc: &str,
    not_after_utc: &str,
    sig_oid: &[u32],
    rsa_bits: usize,
) -> String {
    let der = synthetic_cert_der(cn, not_before_utc, not_after_utc, sig_oid, rsa_bits);
    let b64 = base64_encode(&der);
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----")
}

// -----------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------

#[test]
fn flags_weak_ikev1_3des_md5_dh2_and_asymmetric_ipsec_peers() {
    let mut r1 = dev("r1");
    let tun1 = add_v4_iface(&mut r1.neutral, "Tunnel0", "10.255.0.1/30");
    tun1.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
        mode: Some(TunnelMode::IpsecIpv4),
        tunnel_key: None,
        ipsec_profile: Some("LEGACY_PROF".to_string()),
        pre_shared_key: None,
    }));
    r1.residual = residual_from_cli(
        "crypto isakmp policy 10\n  encr 3des\n  hash md5\n  group 2\ncrypto ipsec transform-set TS_OLD esp-3des esp-md5-hmac\ncrypto ipsec profile LEGACY_PROF\n  set transform-set TS_OLD\n  set pfs group2\n",
    );

    let mut r2 = dev("r2");
    let tun2 = add_v4_iface(&mut r2.neutral, "Tunnel0", "10.255.0.2/30");
    tun2.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        mode: Some(TunnelMode::IpsecIpv4),
        tunnel_key: None,
        ipsec_profile: Some("MODERN_PROF".to_string()),
        pre_shared_key: None,
    }));
    r2.residual = residual_from_cli(
        "crypto ikev2 proposal MODERN\n  encryption aes-gcm-256\n  integrity sha384\n  group 20\ncrypto ipsec transform-set TS_NEW esp-gcm 256\ncrypto ipsec profile MODERN_PROF\n  set transform-set TS_NEW\n  set pfs group20\n",
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);

    let findings = CryptoPostureQuestion::new().execute_findings(&snap);
    let r1_kinds: BTreeSet<_> = findings
        .iter()
        .filter(|f| f.node == "r1")
        .map(|f| f.kind)
        .collect();
    assert!(r1_kinds.contains(&CryptoFindingKind::IkeV1Enabled));
    assert!(r1_kinds.contains(&CryptoFindingKind::WeakVpnCipher));
    assert!(r1_kinds.contains(&CryptoFindingKind::WeakVpnHash));
    assert!(r1_kinds.contains(&CryptoFindingKind::WeakDhGroup));
    assert!(r1_kinds.contains(&CryptoFindingKind::AsymmetricVpnTransform));

    let r2_asym = findings
        .iter()
        .any(|f| f.node == "r2" && f.kind == CryptoFindingKind::AsymmetricVpnTransform);
    assert!(r2_asym, "expected symmetric mismatch finding on r2 as well");

    let table = CryptoPostureQuestion::new().execute(&snap);
    assert!(!table.is_empty());
    let assertion = assert_crypto_posture_clean(&table);
    assert!(assertion.is_failed());
}

#[test]
fn flags_management_plane_sshv1_telnet_http_snmpv2c_snmpv3_md5_des_and_weak_tls() {
    let mut r1 = dev("edge1");
    let mut mgmt = ManagementConfig::default();
    mgmt.access.ssh = Some(SshServiceConfig {
        enabled: true,
        version: Some(1),
        ciphers: vec!["3des-cbc".to_string()],
        kex: vec!["diffie-hellman-group1-sha1".to_string()],
        macs: vec!["hmac-md5".to_string()],
        hostkey_algorithms: vec!["ssh-dss".to_string()],
        ..SshServiceConfig::default()
    });
    mgmt.access.vty_lines.push(LineAccessConfig {
        name: "vty 0 4".to_string(),
        transport_input: vec!["telnet".to_string(), "ssh".to_string()],
        ..LineAccessConfig::default()
    });
    mgmt.access.apis.push(ManagementApiConfig {
        kind: ManagementApiKind::Http,
        enabled: true,
        port: Some(80),
        vrf: None,
        tls_profile: None,
        acl: None,
    });
    mgmt.observability.snmp.communities.push(SnmpCommunity {
        community: SecretValue::new("public"),
        access_mode: "rw".to_string(),
        client_filter: None,
    });
    mgmt.observability.snmp.v3_groups.push(SnmpV3Group {
        name: "LEGACY_GRP".to_string(),
        security_level: SnmpV3SecurityLevel::NoAuthNoPriv,
        read_view: None,
        write_view: None,
        acl: None,
    });
    mgmt.observability.snmp.v3_users.push(SnmpV3User {
        username: "legacy_ops".to_string(),
        group: "LEGACY_GRP".to_string(),
        auth_protocol: Some("md5".to_string()),
        auth_secret: Some(SecretValue::new("authpass")),
        priv_protocol: Some("des".to_string()),
        priv_secret: Some(SecretValue::new("privpass")),
        acl: None,
        localized_key: false,
    });
    mgmt.pki = Some(Box::new(PkiConfig {
        trustpoints: Vec::new(),
        ssl_profiles: vec![TlsSslProfile {
            name: "OLD_TLS".to_string(),
            tls_versions: vec!["1.0".to_string()],
            cipher_list: Some("RC4-SHA:3DES".to_string()),
            certificate: None,
            key_file: None,
        }],
        applications: Vec::new(),
    }));
    r1.neutral.management = Some(std::sync::Arc::new(mgmt));

    let snap = NetworkSnapshot::new().with_device("edge1", r1);
    let findings = CryptoPostureQuestion::new().execute_findings(&snap);
    let kinds: BTreeSet<_> = findings.iter().map(|f| f.kind).collect();

    for expected in [
        CryptoFindingKind::SshV1Enabled,
        CryptoFindingKind::WeakSshAlgorithm,
        CryptoFindingKind::CleartextManagementProtocol,
        CryptoFindingKind::WeakSnmpVersion,
        CryptoFindingKind::WeakSnmpV3Crypto,
        CryptoFindingKind::WeakTlsConfig,
    ] {
        assert!(
            kinds.contains(&expected),
            "missing expected management finding kind {expected:?}; got {kinds:?}"
        );
    }
}

#[test]
fn flags_bgp_ospf_isis_eigrp_and_fhrp_weak_or_missing_auth() {
    let mut r1 = dev("core1");
    let iface = add_v4_iface(&mut r1.neutral, "Ethernet1", "10.0.12.1/30");
    iface.protocols_mut().isis = Some(IsisInterfaceConfig::default());
    iface
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 10,
            virtual_ip: v4_ip("10.0.12.254"),
            virtual_mac: None,
            priority: 110,
            preempt: true,
            auth: None,
        });
    iface
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 20,
            virtual_ip: v4_ip("10.0.12.253"),
            virtual_mac: None,
            priority: 100,
            preempt: false,
            auth: Some(SecretValue::new("cleartext-vrrp")),
        });

    let mut bgp = BgpProcess::new(65_001);
    let mut nbr_no_auth = BgpNeighbor::new(v4_ip("10.0.12.2"));
    nbr_no_auth.remote_as = Some(65_002);
    bgp.neighbors.insert(nbr_no_auth.peer_ip, nbr_no_auth);

    let mut nbr_md5 = BgpNeighbor::new(v4_ip("10.0.12.6"));
    nbr_md5.remote_as = Some(65_003);
    nbr_md5.password = Some(SecretValue::new("bgp-md5-key"));
    bgp.neighbors.insert(nbr_md5.peer_ip, nbr_md5);
    r1.neutral.routing_mut().bgp_processes.push(bgp);

    r1.neutral
        .routing_mut()
        .ospf_processes
        .push(OspfProcess::new("1"));
    r1.neutral
        .routing_mut()
        .eigrp_processes
        .push(EigrpProcess::new(100));

    let snap = NetworkSnapshot::new().with_device("core1", r1);
    let findings = CryptoPostureQuestion::new().execute_findings(&snap);
    let kinds: BTreeSet<_> = findings.iter().map(|f| f.kind).collect();

    assert!(kinds.contains(&CryptoFindingKind::MissingRoutingAuth));
    assert!(kinds.contains(&CryptoFindingKind::WeakRoutingAuth));
    assert!(kinds.contains(&CryptoFindingKind::MissingFhrpAuth));
    assert!(kinds.contains(&CryptoFindingKind::WeakFhrpAuth));

    let resources: BTreeSet<_> = findings.iter().map(|f| f.resource.as_str()).collect();
    assert!(resources.contains("bgp:10.0.12.2"));
    assert!(resources.contains("bgp:10.0.12.6"));
    assert!(resources.contains("ospf:1"));
    assert!(resources.contains("isis:Ethernet1"));
    assert!(resources.contains("eigrp:100"));
    assert!(resources.contains("hsrp:Ethernet1:10"));
    assert!(resources.contains("vrrp:Ethernet1:20"));
}

#[test]
fn x509_der_parser_flags_expired_expiring_sha1_and_1024bit_rsa_while_passing_healthy_cert() {
    // Reference timestamp: 2026-06-01T00:00:00Z
    let ref_epoch = days_from_civil(2026, 6, 1) * SECS_PER_DAY;

    // 1. Expired cert (expired 2026-05-01)
    let expired_pem = synthetic_cert_pem(
        "expired.corp.example",
        "250101000000Z",
        "260501000000Z",
        &[1, 2, 840, 113_549, 1, 1, 11], // sha256WithRSAEncryption
        2048,
    );
    // 2. Expiring within 30d (expires 2026-06-15 -> 14 days left)
    let expiring_pem = synthetic_cert_pem(
        "soon.corp.example",
        "250601000000Z",
        "260615000000Z",
        &[1, 2, 840, 113_549, 1, 1, 11],
        2048,
    );
    // 3. SHA-1 signature + weak 1024-bit RSA key, valid in future
    let weak_pem = synthetic_cert_pem(
        "legacy.corp.example",
        "260101000000Z",
        "280101000000Z",
        &[1, 2, 840, 113_549, 1, 1, 5], // sha1WithRSAEncryption
        1024,
    );
    // 4. Healthy future cert (2048-bit RSA, SHA-256, expires 2028-01-01)
    let healthy_pem = synthetic_cert_pem(
        "healthy.corp.example",
        "260101000000Z",
        "280101000000Z",
        &[1, 2, 840, 113_549, 1, 1, 11],
        2048,
    );

    // Verify direct parser extraction
    let parsed_weak = parse_x509_pem_certificates(&weak_pem)
        .into_iter()
        .next()
        .expect("one cert")
        .expect("valid synthetic DER");
    assert_eq!(parsed_weak.subject, "CN=legacy.corp.example");
    assert_eq!(parsed_weak.signature_algorithm_oid, "1.2.840.113549.1.1.5");
    assert_eq!(parsed_weak.public_key_type, X509PublicKeyType::Rsa);
    assert_eq!(parsed_weak.public_key_bits, 1024);

    let mut r1 = dev("pki-edge");
    let mgmt = ManagementConfig {
        pki: Some(Box::new(PkiConfig {
            trustpoints: vec![
                PkiTrustpoint {
                    name: "TP_EXPIRED".to_string(),
                    kind: "trustpoint".to_string(),
                    certificate_lines: expired_pem.lines().map(str::to_string).collect(),
                    ..PkiTrustpoint::default()
                },
                PkiTrustpoint {
                    name: "TP_SOON".to_string(),
                    kind: "trustpoint".to_string(),
                    certificate_lines: expiring_pem.lines().map(str::to_string).collect(),
                    ..PkiTrustpoint::default()
                },
                PkiTrustpoint {
                    name: "TP_WEAK".to_string(),
                    kind: "trustpoint".to_string(),
                    certificate_lines: weak_pem.lines().map(str::to_string).collect(),
                    ..PkiTrustpoint::default()
                },
                PkiTrustpoint {
                    name: "TP_HEALTHY".to_string(),
                    kind: "trustpoint".to_string(),
                    certificate_lines: healthy_pem.lines().map(str::to_string).collect(),
                    ..PkiTrustpoint::default()
                },
            ],
            ssl_profiles: Vec::new(),
            applications: Vec::new(),
        })),
        ..ManagementConfig::default()
    };
    r1.neutral.management = Some(std::sync::Arc::new(mgmt));

    let snap = NetworkSnapshot::new().with_device("pki-edge", r1);
    let findings = CryptoPostureQuestion::new()
        .with_reference_epoch_secs(ref_epoch)
        .with_cert_expiry_warning_days(30)
        .execute_findings(&snap);

    assert!(findings.iter().any(|f| {
        f.resource == "cert:CN=expired.corp.example"
            && f.kind == CryptoFindingKind::ExpiredCertificate
    }));
    assert!(findings.iter().any(|f| {
        f.resource == "cert:CN=soon.corp.example"
            && f.kind == CryptoFindingKind::ExpiringCertificate
    }));
    assert!(findings.iter().any(|f| {
        f.resource == "cert:CN=legacy.corp.example"
            && f.kind == CryptoFindingKind::WeakCertificateSignature
    }));
    assert!(findings.iter().any(|f| {
        f.resource == "cert:CN=legacy.corp.example"
            && f.kind == CryptoFindingKind::WeakCertificateKey
    }));
    assert!(
        !findings
            .iter()
            .any(|f| f.resource == "cert:CN=healthy.corp.example"),
        "healthy future cert must produce zero findings"
    );
}

#[test]
fn compliance_profile_and_min_severity_filtering() {
    let mut r1 = dev("r1");
    // BGP MD5 -> [NIS2, FIPS-140-3, CNSA-2.0-PQC] (Medium)
    let mut bgp = BgpProcess::new(65_001);
    let mut nbr = BgpNeighbor::new(v4_ip("10.0.0.2"));
    nbr.remote_as = Some(65_002);
    nbr.password = Some(SecretValue::new("md5secret"));
    bgp.neighbors.insert(nbr.peer_ip, nbr);
    r1.neutral.routing_mut().bgp_processes.push(bgp);

    // MACsec 128-bit -> [CNSA-2.0-PQC] only (Low)
    r1.residual = residual_from_cli("mka policy CORP_MKA\n  macsec-cipher-suite gcm-aes-128\n");

    let snap = NetworkSnapshot::new().with_device("r1", r1);

    // PCI-DSS-4.0 excludes CNSA-2.0-only MACsec 128 and FIPS/CNSA BGP MD5
    let pci = CryptoPostureQuestion::new()
        .with_profiles(vec![CryptoComplianceProfile::PciDss4])
        .execute_findings(&snap);
    assert!(
        pci.is_empty(),
        "expected 0 PCI-DSS-4.0 findings, got {pci:?}"
    );

    // FIPS-140-3 includes BGP MD5 but excludes CNSA-2.0-only MACsec 128
    let fips = CryptoPostureQuestion::new()
        .with_profiles(vec![CryptoComplianceProfile::Fips140_3])
        .execute_findings(&snap);
    assert_eq!(fips.len(), 1);
    assert_eq!(fips[0].kind, CryptoFindingKind::WeakRoutingAuth);

    // CNSA-2.0-PQC includes both BGP MD5 and MACsec 128
    let cnsa = CryptoPostureQuestion::new()
        .with_profiles(vec![CryptoComplianceProfile::Cnsa2Pqc])
        .execute_findings(&snap);
    assert_eq!(cnsa.len(), 2);

    // min_severity = Medium filters out Low MACsec finding
    let med_plus = CryptoPostureQuestion::new()
        .with_profiles(vec![CryptoComplianceProfile::Cnsa2Pqc])
        .with_min_severity(FindingSeverity::Medium)
        .execute_findings(&snap);
    assert_eq!(med_plus.len(), 1);
    assert_eq!(med_plus[0].severity, FindingSeverity::Medium);

    // Clean device passes assert_crypto_posture_clean
    let clean_snap = NetworkSnapshot::new().with_device("clean", dev("clean"));
    let clean_table = CryptoPostureQuestion::new().execute(&clean_snap);
    assert!(assert_crypto_posture_clean(&clean_table).is_passed());
    let clean_result = CryptoPostureQuestion::new().execute_result(&clean_snap);
    assert!(clean_result.findings.is_empty());
    assert!(clean_result.remediation_plan.is_empty());
}

fn residual_for_platform(platform: Platform, lines: &str) -> ResidualConfig {
    let tree = Tree::from_str(platform, lines).expect("parse synthetic CLI tree");
    ResidualConfig {
        source_platform: Some(platform),
        tree: Box::new(tree),
        dormant_roots: BTreeSet::new(),
    }
}

fn assert_rollback_inverts_stages(plan: &CryptoUpgradePlan) {
    assert_eq!(
        plan.rollback_stages.len(),
        plan.stages.len(),
        "plan '{}' must have one rollback stage per forward stage",
        plan.plan_id
    );
    let n = plan.stages.len();
    for (idx, rb_stage) in plan.rollback_stages.iter().enumerate() {
        let expected_step = u8::try_from(idx + 1).expect("step fits u8");
        let fwd_stage = &plan.stages[n - 1 - idx];
        assert_eq!(rb_stage.rollback_step, expected_step);
        assert_eq!(
            rb_stage.inverts_stage, fwd_stage.stage_number,
            "rollback step {} in plan '{}' must invert stage {}",
            expected_step, plan.plan_id, fwd_stage.stage_number
        );
        assert_eq!(
            rb_stage.device_commands.len(),
            fwd_stage.device_commands.len()
        );
        for (rb_dev, fwd_dev) in rb_stage
            .device_commands
            .iter()
            .zip(fwd_stage.device_commands.iter())
        {
            assert_eq!(rb_dev.node, fwd_dev.node);
            assert_eq!(rb_dev.dialect, fwd_dev.dialect);
            assert_eq!(rb_dev.commands, fwd_dev.rollback_commands);
            assert!(
                !rb_dev.commands.is_empty(),
                "rollback commands for node '{}' in plan '{}' stage {} must not be empty",
                rb_dev.node,
                plan.plan_id,
                fwd_stage.stage_number
            );
        }
    }
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn synthesizes_peer_coordinated_multi_stage_vpn_upgrade_and_reverse_rollback() {
    let mut r1 = dev("r1");
    let tun1 = add_v4_iface(&mut r1.neutral, "Tunnel0", "10.255.0.1/30");
    tun1.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
        mode: Some(TunnelMode::IpsecIpv4),
        tunnel_key: None,
        ipsec_profile: Some("LEGACY_PROF".to_string()),
        pre_shared_key: None,
    }));
    r1.residual = residual_for_platform(
        Platform::CiscoIos,
        "crypto isakmp policy 10\n  encr 3des\n  hash md5\n  group 2\ncrypto ipsec transform-set TS_OLD esp-3des esp-md5-hmac\ncrypto ipsec profile LEGACY_PROF\n  set transform-set TS_OLD\n  set pfs group2\n",
    );

    let mut r2 = dev("r2");
    let tun2 = add_v4_iface(&mut r2.neutral, "Tunnel0", "10.255.0.2/30");
    tun2.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        mode: Some(TunnelMode::IpsecIpv4),
        tunnel_key: None,
        ipsec_profile: Some("MODERN_PROF".to_string()),
        pre_shared_key: None,
    }));
    r2.residual = residual_for_platform(
        Platform::JuniperJunos,
        "set security ike proposal MODERN encryption-algorithm aes-256-gcm\nset security ike proposal MODERN dh-group group20\n",
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);

    let result = CryptoPostureQuestion::new().execute_result(&snap);
    assert!(!result.findings.is_empty());
    assert_eq!(result.remediation_plan.peer_coordinated_plans, 1);

    let vpn_plan = result
        .remediation_plan
        .plans
        .iter()
        .find(|p| p.plan_id == "vpn-peer:r1:Tunnel0<->r2:Tunnel0")
        .expect("expected peer-coordinated VPN upgrade plan");

    assert_eq!(
        vpn_plan.coordination,
        CryptoPlanCoordination::PeerCoordinated
    );
    assert!(vpn_plan.hitless);
    assert_eq!(vpn_plan.nodes, vec!["r1".to_string(), "r2".to_string()]);
    assert_eq!(
        vpn_plan.stages.len(),
        3,
        "expected 3 hitless transition stages"
    );

    // Stage 1: adds strong IKEv2/AES-256-GCM proposal alongside legacy on BOTH peers
    assert_eq!(vpn_plan.stages[0].device_commands.len(), 2);
    let r1_s1 = vpn_plan.stages[0].device_commands[0].remediation_cli();
    let r2_s1 = vpn_plan.stages[0].device_commands[1].remediation_cli();
    assert!(r1_s1.contains("crypto ikev2 proposal HCFG_IKEV2_PROP"));
    assert!(r1_s1.contains("encryption aes-gcm-256"));
    assert!(r2_s1.contains("set security ike proposal HCFG_IKEV2_PROP"));
    assert!(r2_s1.contains("aes-256-gcm"));
    // Stage 1 does NOT remove legacy ISAKMP yet
    assert!(!r1_s1.contains("no crypto isakmp policy"));

    // Stage 2: cutover tunnel interfaces on BOTH peers
    let r1_s2 = vpn_plan.stages[1].device_commands[0].remediation_cli();
    let r1_s2_rb = vpn_plan.stages[1].device_commands[0].rollback_cli();
    assert!(r1_s2.contains("tunnel protection ipsec profile HCFG_MODERN_IPSEC"));
    assert!(r1_s2_rb.contains("tunnel protection ipsec profile LEGACY_PROF"));

    // Stage 3: removes legacy ISAKMP & weak transform-set on r1
    let r1_s3 = vpn_plan.stages[2].device_commands[0].remediation_cli();
    let r1_s3_rb = vpn_plan.stages[2].device_commands[0].rollback_cli();
    assert!(r1_s3.contains("no crypto isakmp policy 10"));
    assert!(r1_s3.contains("no crypto ipsec transform-set TS_OLD"));
    assert!(r1_s3_rb.contains("crypto isakmp policy 10"));
    assert!(r1_s3_rb.contains("crypto ipsec transform-set TS_OLD"));

    // Verify rollback stages strictly invert stages 3 -> 2 -> 1
    assert_rollback_inverts_stages(vpn_plan);

    // Verify JSON serialization round-trip
    let json = serde_json::to_string(&result).expect("serialize CryptoPostureResult");
    let decoded: CryptoPostureResult =
        serde_json::from_str(&json).expect("deserialize CryptoPostureResult");
    assert_eq!(decoded, result);
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn synthesizes_single_device_management_and_x509_remediation_and_rollback() {
    let ref_epoch = days_from_civil(2026, 6, 1) * SECS_PER_DAY;
    let expired_pem = synthetic_cert_pem(
        "expired.corp.example",
        "250101000000Z",
        "260501000000Z",
        &[1, 2, 840, 113_549, 1, 1, 5],
        1024,
    );

    let mut edge = dev("edge-eos");
    edge.residual = ResidualConfig::empty_for_platform(Platform::AristaEos);
    let mut mgmt = ManagementConfig::default();
    mgmt.access.ssh = Some(SshServiceConfig {
        enabled: true,
        version: Some(1),
        ciphers: vec!["3des-cbc".to_string()],
        ..SshServiceConfig::default()
    });
    mgmt.access.vty_lines.push(LineAccessConfig {
        name: "vty 0 4".to_string(),
        transport_input: vec!["telnet".to_string()],
        ..LineAccessConfig::default()
    });
    mgmt.access.apis.push(ManagementApiConfig {
        kind: ManagementApiKind::Http,
        enabled: true,
        port: Some(80),
        vrf: None,
        tls_profile: None,
        acl: None,
    });
    mgmt.observability.snmp.communities.push(SnmpCommunity {
        community: SecretValue::new("public"),
        access_mode: "rw".to_string(),
        client_filter: None,
    });
    mgmt.pki = Some(Box::new(PkiConfig {
        trustpoints: vec![PkiTrustpoint {
            name: "TP_EXP".to_string(),
            kind: "trustpoint".to_string(),
            certificate_lines: expired_pem.lines().map(str::to_string).collect(),
            ..PkiTrustpoint::default()
        }],
        ssl_profiles: vec![TlsSslProfile {
            name: "LEGACY_TLS".to_string(),
            tls_versions: vec!["1.0".to_string()],
            cipher_list: Some("RC4-SHA".to_string()),
            certificate: None,
            key_file: None,
        }],
        applications: Vec::new(),
    }));
    edge.neutral.management = Some(std::sync::Arc::new(mgmt));

    let snap = NetworkSnapshot::new().with_device("edge-eos", edge);
    let q = CryptoPostureQuestion::new()
        .with_reference_epoch_secs(ref_epoch)
        .with_include_remediation(true);

    let result = q.execute_result(&snap);
    let plan_ids: BTreeSet<&str> = result
        .remediation_plan
        .plans
        .iter()
        .map(|p| p.plan_id.as_str())
        .collect();

    for expected in [
        "mgmt:edge-eos:ssh",
        "mgmt:edge-eos:cleartext-access",
        "mgmt:edge-eos:snmp",
        "mgmt:edge-eos:tls",
        "pki:edge-eos:cert-rotation",
    ] {
        assert!(
            plan_ids.contains(expected),
            "missing expected single-device plan '{expected}'; got {plan_ids:?}"
        );
    }

    for plan in &result.remediation_plan.plans {
        assert_eq!(plan.coordination, CryptoPlanCoordination::SingleDevice);
        assert_rollback_inverts_stages(plan);
        assert!(!plan.remediation_script_for_node("edge-eos").is_empty());
        assert!(!plan.rollback_script_for_node("edge-eos").is_empty());
    }

    // Verify Arista EOS dialect syntax in TLS and SSH plans
    let tls_plan = result
        .remediation_plan
        .plans
        .iter()
        .find(|p| p.plan_id == "mgmt:edge-eos:tls")
        .expect("tls plan");
    assert!(
        tls_plan
            .remediation_script_for_node("edge-eos")
            .contains("ssl profile LEGACY_TLS")
    );

    // Verify include_remediation attaches commands onto AnswerTable
    let table = q.execute(&snap);
    assert!(!table.is_empty());
    for row in table.rows() {
        assert!(matches!(
            row.get("plan_id"),
            Some(AnswerValue::String(id)) if !id.is_empty()
        ));
        assert!(matches!(
            row.get("remediation_commands"),
            Some(AnswerValue::List(cmds)) if !cmds.is_empty()
        ));
        assert!(matches!(
            row.get("rollback_commands"),
            Some(AnswerValue::List(cmds)) if !cmds.is_empty()
        ));
    }

    // Verify remediation plan table output
    let plan_table = q.execute_remediation_table(&snap);
    assert_eq!(plan_table.len(), result.remediation_plan.total_plans);
}

#[test]
#[allow(clippy::too_many_lines)]
fn synthesizes_peer_coordinated_bgp_fhrp_macsec_and_multi_vendor_dialects() {
    let mut r1 = dev("r1");
    r1.residual = residual_for_platform(
        Platform::CiscoNxos,
        "macsec policy OLD_MKA\n  cipher-suite null\n",
    );
    let i1 = add_v4_iface(&mut r1.neutral, "Ethernet1", "10.0.12.1/30");
    i1.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 10,
            virtual_ip: v4_ip("10.0.12.254"),
            virtual_mac: None,
            priority: 110,
            preempt: true,
            auth: None,
        });
    let mut bgp1 = BgpProcess::new(65_001);
    let mut nbr1 = BgpNeighbor::new(v4_ip("10.0.12.2"));
    nbr1.remote_as = Some(65_002);
    nbr1.password = Some(SecretValue::new("old-md5"));
    bgp1.neighbors.insert(nbr1.peer_ip, nbr1);
    r1.neutral.routing_mut().bgp_processes.push(bgp1);

    let mut r2 = dev("r2");
    r2.residual = residual_for_platform(
        Platform::CiscoXr,
        "mka policy OLD_MKA\n  macsec-cipher-suite gcm-aes-128\n",
    );
    let i2 = add_v4_iface(&mut r2.neutral, "Ethernet1", "10.0.12.2/30");
    i2.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 10,
            virtual_ip: v4_ip("10.0.12.254"),
            virtual_mac: None,
            priority: 100,
            preempt: false,
            auth: None,
        });
    let mut bgp2 = BgpProcess::new(65_002);
    let mut nbr2 = BgpNeighbor::new(v4_ip("10.0.12.1"));
    nbr2.remote_as = Some(65_001);
    nbr2.password = Some(SecretValue::new("old-md5"));
    bgp2.neighbors.insert(nbr2.peer_ip, nbr2);
    r2.neutral.routing_mut().bgp_processes.push(bgp2);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);

    let plan = CryptoPostureQuestion::new().execute_remediation_plan(&snap);
    assert_eq!(plan.peer_coordinated_plans, 3);

    let bgp_plan = plan
        .plans
        .iter()
        .find(|p| p.plan_id == "routing-bgp:peer:r1<->r2")
        .expect("peer-coordinated BGP TCP-AO plan");
    assert_eq!(bgp_plan.stages.len(), 3);
    assert_rollback_inverts_stages(bgp_plan);
    assert!(
        bgp_plan
            .remediation_script_for_node("r1")
            .contains("neighbor 10.0.12.2 ao HCFG_BGP_AO")
    );
    assert!(
        bgp_plan
            .remediation_script_for_node("r1")
            .contains("no neighbor 10.0.12.2 password")
    );
    assert!(
        bgp_plan
            .rollback_script_for_node("r1")
            .contains("neighbor 10.0.12.2 password <PREVIOUS_MD5_SECRET>")
    );

    let fhrp_plan = plan
        .plans
        .iter()
        .find(|p| p.plan_id == "fhrp:hsrp:10:10.0.12.254")
        .expect("peer-coordinated FHRP plan");
    assert_eq!(
        fhrp_plan.coordination,
        CryptoPlanCoordination::PeerCoordinated
    );
    assert_rollback_inverts_stages(fhrp_plan);

    let macsec_plan = plan
        .plans
        .iter()
        .find(|p| p.plan_id == "macsec-peer:r1<->r2")
        .expect("peer-coordinated MACsec plan");
    assert_eq!(
        macsec_plan.coordination,
        CryptoPlanCoordination::PeerCoordinated
    );
    assert_rollback_inverts_stages(macsec_plan);

    // Verify FortiOS, PAN-OS, and Generic dialect detection & synthesis
    let mut fg = dev("fg1");
    fg.residual = ResidualConfig::empty_for_platform(Platform::FortinetFortios);
    assert_eq!(
        detect_device_dialect(&fg),
        CryptoRemediationDialect::FortinetFortios
    );

    let mut pan_dev = dev("pan1");
    pan_dev.residual = residual_for_platform(
        Platform::Generic,
        "set network ike crypto-profiles ike-crypto-profiles LEGACY encryption 3des\n",
    );
    assert_eq!(
        detect_device_dialect(&pan_dev),
        CryptoRemediationDialect::PanOs
    );
    let pan_snap = NetworkSnapshot::new().with_device("pan1", pan_dev);
    let pan_plan = CryptoPostureQuestion::new().execute_remediation_plan(&pan_snap);
    assert!(!pan_plan.is_empty());
    assert!(
        pan_plan.plans[0]
            .remediation_script_for_node("pan1")
            .contains("set network ike crypto-profiles")
    );
    assert_rollback_inverts_stages(&pan_plan.plans[0]);
}
