//! Comprehensive vendor-neutral behavioral tests for `crypto_posture.rs`
//! (Wave 1.8 fleet-wide cryptographic posture & embedded X.509 certificate auditor).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_auditors::{
    CryptoComplianceProfile, CryptoFindingKind, CryptoPostureQuestion, FindingSeverity,
    X509PublicKeyType, assert_crypto_posture_clean, parse_x509_der, parse_x509_pem_certificates,
};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    BgpNeighbor, BgpProcess, EigrpProcess, FhrpProtocol, FirstHopRedundancyGroup,
    IsisInterfaceConfig, IsisProcess, LineAccessConfig, ManagementApiConfig, ManagementApiKind,
    ManagementConfig, NeutralConfig, NeutralDeviceConfig, NeutralInterface, OspfProcess, PkiConfig,
    PkiTrustpoint, ResidualConfig, SecretValue, SnmpCommunity, SnmpTrapHost, SnmpV3Group,
    SnmpV3SecurityLevel, SnmpV3User, SshServiceConfig, TlsSslProfile, TunnelConfig, TunnelMode,
    VendorExtension,
};
use hier_config_topology::NetworkSnapshot;

fn residual_from_cli(cli: &str) -> ResidualConfig {
    let tree = Tree::from_str(Platform::CiscoIos, cli).expect("parse synthetic CLI");
    ResidualConfig {
        source_platform: Some(Platform::CiscoIos),
        tree: Box::new(tree),
        dormant_roots: BTreeSet::new(),
    }
}

fn new_dev(name: &str) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.set_hostname(name);
    NeutralDeviceConfig::from_neutral(cfg)
}

// ---------------------------------------------------------------------------
// Synthetic ASN.1 DER X.509 Certificate Builder (100% synthetic, zero real certs)
// ---------------------------------------------------------------------------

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

fn der_dn(cn: &str, org: Option<&str>) -> Vec<u8> {
    let mut rdns = Vec::new();
    if let Some(o) = org {
        let atv = der_seq(&[der_oid(&[2, 5, 4, 10]), der_tlv(0x13, o.as_bytes())]);
        rdns.push(der_tlv(0x31, &atv));
    }
    let atv = der_seq(&[der_oid(&[2, 5, 4, 3]), der_tlv(0x0C, cn.as_bytes())]);
    rdns.push(der_tlv(0x31, &atv));
    der_seq(&rdns)
}

fn der_rsa_spki(modulus_bits: usize) -> Vec<u8> {
    let byte_len = modulus_bits / 8;
    let mut mod_bytes = vec![0x00, 0x80];
    mod_bytes.resize(byte_len + 1, 0x55);
    let rsa_pub = der_seq(&[
        der_tlv(0x02, &mod_bytes),
        der_tlv(0x02, &[0x01, 0x00, 0x01]),
    ]);
    let mut bit_str = vec![0x00];
    bit_str.extend_from_slice(&rsa_pub);
    let alg_id = der_seq(&[der_oid(&[1, 2, 840, 113_549, 1, 1, 1]), der_tlv(0x05, &[])]);
    der_seq(&[alg_id, der_tlv(0x03, &bit_str)])
}

fn der_ec_spki(curve_oid: &[u32]) -> Vec<u8> {
    let alg_id = der_seq(&[der_oid(&[1, 2, 840, 10_045, 2, 1]), der_oid(curve_oid)]);
    der_seq(&[alg_id, der_tlv(0x03, &[0x00, 0x04, 0x11, 0x22])])
}

fn der_ed_spki(key_oid: &[u32]) -> Vec<u8> {
    let alg_id = der_seq(&[der_oid(key_oid)]);
    der_seq(&[alg_id, der_tlv(0x03, &[0x00, 0xAA, 0xBB, 0xCC])])
}

fn synthetic_cert_der(
    cn: &str,
    not_before_tag: u8,
    not_before: &str,
    not_after_tag: u8,
    not_after: &str,
    sig_oid: &[u32],
    spki: Vec<u8>,
) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    let sig_alg = der_seq(&[der_oid(sig_oid), der_tlv(0x05, &[])]);
    let issuer = der_dn("Synthetic-CA", Some("ExampleOrg"));
    let validity = der_seq(&[
        der_tlv(not_before_tag, not_before.as_bytes()),
        der_tlv(not_after_tag, not_after.as_bytes()),
    ]);
    let subject = der_dn(cn, Some("ExampleOrg"));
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

fn b64_encode(bytes: &[u8]) -> String {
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

fn wrap_pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
        b64_encode(der)
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn b90_crypto_posture_profiles_vpn_macsec_symmetry_and_management() {
    // 1. CryptoComplianceProfile parsing, Display, as_str.
    for (raw, expected) in [
        ("PCI-DSS-4.0", Some(CryptoComplianceProfile::PciDss4)),
        ("pci", Some(CryptoComplianceProfile::PciDss4)),
        ("NIS2", Some(CryptoComplianceProfile::Nis2)),
        ("FIPS-140-3", Some(CryptoComplianceProfile::Fips140_3)),
        ("fips", Some(CryptoComplianceProfile::Fips140_3)),
        ("CNSA-2.0-PQC", Some(CryptoComplianceProfile::Cnsa2Pqc)),
        ("pqc", Some(CryptoComplianceProfile::Cnsa2Pqc)),
        ("unknown", None),
    ] {
        assert_eq!(CryptoComplianceProfile::parse(raw), expected);
    }
    assert_eq!(
        format!("{}", CryptoComplianceProfile::PciDss4),
        "PCI-DSS-4.0"
    );
    assert_eq!(CryptoFindingKind::IkeV1Enabled.as_str(), "ikev1_enabled");

    // 2. Clean device -> assert_crypto_posture_clean passes.
    let clean_snap = NetworkSnapshot::new().with_device("clean1", new_dev("clean1"));
    let clean_table = CryptoPostureQuestion::new().execute(&clean_snap);
    assert!(assert_crypto_posture_clean(&clean_table).is_passed());

    // 3. VPN (IKEv1, weak ciphers DES/3DES/RC4/NULL, weak hashes MD5/SHA-1, DH groups 1/2/5/14,
    //    MACsec cleartext & 128-bit) + reciprocal IPsec peer transform asymmetry.
    let mut dev_a = new_dev("vpn-a");
    let mut tun_a = NeutralInterface::new("Tunnel0");
    tun_a.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::IpsecIpv4),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        tunnel_key: None,
        ipsec_profile: Some("PROF_A".to_string()),
        pre_shared_key: None,
    }));
    dev_a
        .neutral
        .interfaces
        .insert("Tunnel0".to_string(), tun_a);
    dev_a.residual = residual_from_cli(
        "\
crypto isakmp policy 10
 encryption 3des
 hash md5
 group 2
crypto isakmp policy 20
 encryption des
 hash sha
 group 14
crypto ipsec transform-set TS_A esp-null esp-md5-hmac
crypto ipsec transform-set TS_RC4 rc4 hmac-sha1
crypto ipsec profile PROF_A
 set transform-set TS_A
 set pfs group5
macsec policy MKA_CLEAR
 cipher-suite null
macsec policy MKA_128
 cipher-suite gcm-aes-128
",
    );

    let mut dev_b = new_dev("vpn-b");
    let mut tun_b = NeutralInterface::new("Tunnel0");
    tun_b.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::IpsecIpv4),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        tunnel_key: None,
        ipsec_profile: Some("PROF_B".to_string()),
        pre_shared_key: None,
    }));
    dev_b
        .neutral
        .interfaces
        .insert("Tunnel0".to_string(), tun_b);
    let mut ext_b = VendorExtension::for_platform(Platform::CiscoIos);
    ext_b.data_mut().stanzas.insert(
        "crypto ikev2 proposal PROP_B".to_string(),
        vec![
            "encryption aes-gcm-256".to_string(),
            "integrity sha384".to_string(),
            "group 20".to_string(),
        ],
    );
    ext_b.data_mut().stanzas.insert(
        "crypto ipsec transform-set TS_B esp-aes 256 esp-sha256-hmac".to_string(),
        vec![],
    );
    ext_b.data_mut().stanzas.insert(
        "crypto ipsec profile PROF_B".to_string(),
        vec![
            "set transform-set TS_B".to_string(),
            "set pfs group20".to_string(),
        ],
    );
    dev_b.vendor_ext = Some(Arc::new(ext_b));

    // 4. Management plane (SSHv1, weak ciphers/KEX/MAC/hostkey, VTY telnet, telnet daemon,
    //    HTTP API, cleartext web-management, SNMPv1/v2c RO/RW, trap host, SNMPv3 groups & users,
    //    TLS deprecated versions & weak ciphers).
    let mut dev_mgmt = new_dev("mgmt1");
    let mut mgmt = ManagementConfig::default();
    mgmt.access.ssh = Some(SshServiceConfig {
        enabled: true,
        version: Some(1),
        ciphers: vec!["3des-cbc".to_string(), "aes256-gcm@openssh.com".to_string()],
        kex: vec!["diffie-hellman-group14-sha1".to_string()],
        macs: vec!["hmac-md5".to_string()],
        hostkey_algorithms: vec!["ssh-dss".to_string()],
        ..SshServiceConfig::default()
    });
    mgmt.access.vty_lines.push(LineAccessConfig {
        name: "vty 0 4".to_string(),
        transport_input: vec!["telnet".to_string(), "ssh".to_string()],
        ..LineAccessConfig::default()
    });
    mgmt.access.telnet_listen_mode = Some("all".to_string());
    mgmt.access.apis.push(ManagementApiConfig {
        kind: ManagementApiKind::Http,
        enabled: true,
        port: Some(80),
        vrf: None,
        tls_profile: None,
        acl: None,
    });
    mgmt.access.web_listen_mode = Some("all".to_string());
    mgmt.access.web_ssl = false;

    mgmt.observability.snmp.communities.push(SnmpCommunity {
        community: SecretValue::new("public"),
        access_mode: "ro".to_string(),
        client_filter: None,
    });
    mgmt.observability.snmp.communities.push(SnmpCommunity {
        community: SecretValue::new("private"),
        access_mode: "rw".to_string(),
        client_filter: None,
    });
    mgmt.observability.snmp.trap_hosts.push(SnmpTrapHost {
        host: "192.0.2.50".to_string(),
        version: "2c".to_string(),
        credential: Some(SecretValue::new("trap")),
        vrf: None,
    });
    mgmt.observability.snmp.v3_groups.push(SnmpV3Group {
        name: "G_NOAUTH".to_string(),
        security_level: SnmpV3SecurityLevel::NoAuthNoPriv,
        read_view: None,
        write_view: None,
        acl: None,
    });
    mgmt.observability.snmp.v3_groups.push(SnmpV3Group {
        name: "G_AUTHNOPRIV".to_string(),
        security_level: SnmpV3SecurityLevel::AuthNoPriv,
        read_view: None,
        write_view: None,
        acl: None,
    });
    mgmt.observability.snmp.v3_users.push(SnmpV3User {
        username: "u_none".to_string(),
        group: "G_NOAUTH".to_string(),
        auth_protocol: None,
        auth_secret: None,
        priv_protocol: None,
        priv_secret: None,
        acl: None,
        localized_key: false,
    });
    mgmt.observability.snmp.v3_users.push(SnmpV3User {
        username: "u_md5_des".to_string(),
        group: "G_AUTHNOPRIV".to_string(),
        auth_protocol: Some("md5".to_string()),
        auth_secret: Some(SecretValue::new("authpass")),
        priv_protocol: Some("3des".to_string()),
        priv_secret: Some(SecretValue::new("privpass")),
        acl: None,
        localized_key: false,
    });
    mgmt.observability.snmp.v3_users.push(SnmpV3User {
        username: "u_sha1_aes".to_string(),
        group: "G_AUTHNOPRIV".to_string(),
        auth_protocol: Some("sha1".to_string()),
        auth_secret: Some(SecretValue::new("authpass2")),
        priv_protocol: Some("aes256".to_string()),
        priv_secret: Some(SecretValue::new("privpass2")),
        acl: None,
        localized_key: false,
    });
    mgmt.pki = Some(Box::new(PkiConfig {
        trustpoints: Vec::new(),
        ssl_profiles: vec![TlsSslProfile {
            name: "LEGACY_TLS".to_string(),
            tls_versions: vec!["tls1.0".to_string(), "1.1".to_string()],
            cipher_list: Some("RC4-SHA:3DES:NULL".to_string()),
            certificate: None,
            key_file: None,
        }],
        applications: Vec::new(),
    }));
    dev_mgmt.neutral.management = Some(Arc::new(mgmt));

    let snap = NetworkSnapshot::new()
        .with_device("vpn-a", dev_a)
        .with_device("vpn-b", dev_b)
        .with_device("mgmt1", dev_mgmt);

    let all_findings = CryptoPostureQuestion::new().execute_findings(&snap);
    let kinds: BTreeSet<_> = all_findings.iter().map(|f| f.kind).collect();
    for expected in [
        CryptoFindingKind::IkeV1Enabled,
        CryptoFindingKind::WeakVpnCipher,
        CryptoFindingKind::WeakVpnHash,
        CryptoFindingKind::WeakDhGroup,
        CryptoFindingKind::AsymmetricVpnTransform,
        CryptoFindingKind::WeakMacsecCipher,
        CryptoFindingKind::SshV1Enabled,
        CryptoFindingKind::WeakSshAlgorithm,
        CryptoFindingKind::CleartextManagementProtocol,
        CryptoFindingKind::WeakSnmpVersion,
        CryptoFindingKind::WeakSnmpV3Crypto,
        CryptoFindingKind::WeakTlsConfig,
    ] {
        assert!(kinds.contains(&expected), "missing finding {expected:?}");
    }

    let table = CryptoPostureQuestion::new()
        .with_nodes(vec!["vpn-a".to_string(), "mgmt1".to_string()])
        .with_profiles(vec![CryptoComplianceProfile::Cnsa2Pqc])
        .with_min_severity(FindingSeverity::High)
        .execute(&snap);
    assert!(assert_crypto_posture_clean(&table).is_failed());
}

#[test]
#[allow(clippy::too_many_lines)]
fn b90_crypto_posture_routing_fhrp_and_x509_certificates() {
    // 1. Routing (BGP missing/MD5/TCP-AO, OSPF missing/MD5/cleartext, IS-IS missing/MD5/simple,
    //    EIGRP missing/MD5) & FHRP (HSRP/VRRP missing/MD5/cleartext/key-chain).
    let mut dev_r1 = new_dev("r1");
    let mut bgp = BgpProcess::new(65001);
    let mut nbr_noauth = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
    nbr_noauth.remote_as = Some(65002);
    let mut nbr_ibgp_noauth = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)));
    nbr_ibgp_noauth.remote_as = Some(65001);
    let mut nbr_md5 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)));
    nbr_md5.remote_as = Some(65003);
    nbr_md5.password = Some(SecretValue::new("bgp-md5-key"));
    let mut nbr_ao = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)));
    nbr_ao.remote_as = Some(65004);
    bgp.neighbors.insert(nbr_noauth.peer_ip, nbr_noauth);
    bgp.neighbors
        .insert(nbr_ibgp_noauth.peer_ip, nbr_ibgp_noauth);
    bgp.neighbors.insert(nbr_md5.peer_ip, nbr_md5);
    bgp.neighbors.insert(nbr_ao.peer_ip, nbr_ao);
    dev_r1.neutral.routing_mut().bgp_processes.push(bgp);
    dev_r1
        .neutral
        .routing_mut()
        .ospf_processes
        .push(OspfProcess::new("1"));
    dev_r1
        .neutral
        .routing_mut()
        .isis_processes
        .push(IsisProcess::new("CORE"));
    dev_r1
        .neutral
        .routing_mut()
        .eigrp_processes
        .push(EigrpProcess::new(100));

    let mut eth0 = NeutralInterface::new("Ethernet0");
    eth0.protocols_mut().isis = Some(IsisInterfaceConfig::default());
    eth0.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 1,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
            virtual_mac: None,
            priority: 100,
            preempt: false,
            auth: None,
        });
    eth0.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 2,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 253)),
            virtual_mac: None,
            priority: 100,
            preempt: false,
            auth: Some(SecretValue::new("plain-hsrp")),
        });
    eth0.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 3,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 252)),
            virtual_mac: None,
            priority: 100,
            preempt: false,
            auth: Some(SecretValue::new("md5-vrrp")),
        });
    dev_r1
        .neutral
        .interfaces
        .insert("Ethernet0".to_string(), eth0);

    dev_r1.residual = residual_from_cli(
        "\
router bgp 65001
 neighbor 192.0.2.5 ao KEYCHAIN_AO
interface Ethernet1
 ip ospf authentication message-digest
 ip ospf authentication simple
 isis authentication mode md5
 isis authentication mode text
 ip authentication mode eigrp 100 md5
interface Ethernet0
 vrrp 3 authentication md5 key-string 0 test
",
    );

    let mut dev_r2 = new_dev("r2");
    dev_r2
        .neutral
        .routing_mut()
        .ospf_processes
        .push(OspfProcess::new("2"));
    dev_r2
        .neutral
        .routing_mut()
        .isis_processes
        .push(IsisProcess::new("EDGE"));
    dev_r2
        .neutral
        .routing_mut()
        .eigrp_processes
        .push(EigrpProcess::new(200));

    // 2. X.509 certificates (expired + MD5 + RSA-1024, expiring + SHA-1, EC P-384,
    //    Ed25519, Ed448, GeneralizedTime, malformed DER/base64).
    let expired_weak_der = synthetic_cert_der(
        "expired.example",
        0x17,
        "200101000000Z",
        0x17,
        "240101000000Z",
        &[1, 2, 840, 113_549, 1, 1, 4], // md5WithRSAEncryption
        der_rsa_spki(1024),
    );
    let expiring_sha1_der = synthetic_cert_der(
        "expiring.example",
        0x17,
        "250101000000Z",
        0x17,
        "260615000000Z",
        &[1, 2, 840, 113_549, 1, 1, 5], // sha1WithRSAEncryption
        der_rsa_spki(2048),
    );
    let ec_p384_der = synthetic_cert_der(
        "ec384.example",
        0x18,
        "20250101000000Z",
        0x18,
        "20300101000000Z",
        &[1, 2, 840, 10_045, 4, 3, 3], // ecdsa-with-SHA384
        der_ec_spki(&[1, 3, 132, 0, 34]),
    );
    let ed25519_der = synthetic_cert_der(
        "ed25519.example",
        0x17,
        "250101000000Z",
        0x17,
        "300101000000Z",
        &[1, 3, 101, 112], // Ed25519
        der_ed_spki(&[1, 3, 101, 112]),
    );
    let ed448_der = synthetic_cert_der(
        "ed448.example",
        0x17,
        "250101000000Z",
        0x17,
        "300101000000Z",
        &[1, 3, 101, 113], // Ed448
        der_ed_spki(&[1, 3, 101, 113]),
    );

    let parsed_ec = parse_x509_der(&ec_p384_der).expect("parse EC P-384");
    assert_eq!(parsed_ec.public_key_type, X509PublicKeyType::Ec);
    assert_eq!(parsed_ec.public_key_bits, 384);
    let parsed_ed25519 = parse_x509_der(&ed25519_der).expect("parse Ed25519");
    assert_eq!(parsed_ed25519.public_key_type, X509PublicKeyType::Ed25519);
    let parsed_ed448 = parse_x509_der(&ed448_der).expect("parse Ed448");
    assert_eq!(parsed_ed448.public_key_type, X509PublicKeyType::Ed448);

    // Malformed DER / PEM error paths.
    assert!(parse_x509_der(&[]).is_err());
    assert!(parse_x509_der(&[0x02, 0x01, 0x00]).is_err());
    let pem_bundle = format!(
        "{}\n{}\n-----BEGIN CERTIFICATE-----\n!!!invalid_base64!!!\n-----END CERTIFICATE-----",
        wrap_pem(&expired_weak_der),
        wrap_pem(&expiring_sha1_der)
    );
    let pem_results = parse_x509_pem_certificates(&pem_bundle);
    assert_eq!(pem_results.len(), 3);
    assert!(pem_results[0].is_ok());
    assert!(pem_results[1].is_ok());
    assert!(pem_results[2].is_err());

    // Attach PEM certificates to a device's PKI trustpoint.
    let mut dev_pki = new_dev("pki1");
    let pki_mgmt = ManagementConfig {
        pki: Some(Box::new(PkiConfig {
            trustpoints: vec![PkiTrustpoint {
                name: "TP_EDGE".to_string(),
                certificate_lines: pem_bundle.lines().map(ToOwned::to_owned).collect(),
                ..PkiTrustpoint::default()
            }],
            ssl_profiles: Vec::new(),
            applications: Vec::new(),
        })),
        ..ManagementConfig::default()
    };
    dev_pki.neutral.management = Some(Arc::new(pki_mgmt));

    let snap = NetworkSnapshot::new()
        .with_device("r1", dev_r1)
        .with_device("r2", dev_r2)
        .with_device("pki1", dev_pki);

    // Reference epoch: 2026-06-01 00:00:00 UTC (~1780272000) -> 2024 cert is expired, 2026-06-15 is expiring within 30d.
    let findings = CryptoPostureQuestion::new()
        .with_reference_epoch_secs(1_780_272_000)
        .with_cert_expiry_warning_days(30)
        .execute_findings(&snap);
    let kinds: BTreeSet<_> = findings.iter().map(|f| f.kind).collect();
    for expected in [
        CryptoFindingKind::MissingRoutingAuth,
        CryptoFindingKind::WeakRoutingAuth,
        CryptoFindingKind::MissingFhrpAuth,
        CryptoFindingKind::WeakFhrpAuth,
        CryptoFindingKind::ExpiredCertificate,
        CryptoFindingKind::ExpiringCertificate,
        CryptoFindingKind::WeakCertificateSignature,
        CryptoFindingKind::WeakCertificateKey,
    ] {
        assert!(kinds.contains(&expected), "missing finding {expected:?}");
    }
}

fn dev_with_platform(name: &str, platform: Platform) -> NeutralDeviceConfig {
    let mut dev = new_dev(name);
    dev.residual.source_platform = Some(platform);
    dev
}

fn dev_with_raw_provenance(name: &str, raw: &str) -> NeutralDeviceConfig {
    let mut dev = new_dev(name);
    dev.provenance = Some(Arc::new(hier_config_ir::SourceProvenance {
        raw_config: Some(raw.to_string()),
        ..hier_config_ir::SourceProvenance::default()
    }));
    dev
}

#[allow(clippy::too_many_lines)]
fn add_full_weak_domains(
    dev: &mut NeutralDeviceConfig,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    local_as: u32,
    peer_as: u32,
    pem_bundle: &str,
) {
    // Interface with IP, HSRP, VRRP, Tunnel
    let mut eth0 = NeutralInterface::new("Ethernet0")
        .with_ipv4_address(format!("{local_ip}/30").parse().expect("eth0 ip"));
    eth0.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            virtual_mac: None,
            priority: 110,
            preempt: true,
            auth: Some(SecretValue::new("cleartext-hsrp")),
        });
    eth0.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 20,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            virtual_mac: None,
            priority: 100,
            preempt: true,
            auth: None,
        });
    dev.neutral.interfaces.insert("Ethernet0".into(), eth0);

    let mut tun0 = NeutralInterface::new("Tunnel0");
    tun0.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::IpsecIpv4),
        source_ip: Some(IpAddr::V4(local_ip)),
        destination_ip: Some(IpAddr::V4(peer_ip)),
        tunnel_key: None,
        ipsec_profile: Some("LEGACY_PROF".to_string()),
        pre_shared_key: None,
    }));
    dev.neutral.interfaces.insert("Tunnel0".into(), tun0);

    // Routing: BGP (MD5 + missing), OSPF, IS-IS, EIGRP
    let mut bgp = BgpProcess::new(local_as);
    let mut nbr = BgpNeighbor::new(IpAddr::V4(peer_ip));
    nbr.remote_as = Some(peer_as);
    nbr.password = Some(SecretValue::new("weak-md5-secret"));
    bgp.neighbors.insert(IpAddr::V4(peer_ip), nbr);
    dev.neutral.routing_mut().bgp_processes.push(bgp);
    dev.neutral
        .routing_mut()
        .ospf_processes
        .push(OspfProcess::new("1"));
    dev.neutral
        .routing_mut()
        .isis_processes
        .push(IsisProcess::new("CORE"));
    dev.neutral
        .routing_mut()
        .eigrp_processes
        .push(EigrpProcess::new(100));

    // Management: SSHv1 + weak algos, Telnet, HTTP, SNMPv2c + SNMPv3 weak, TLS, PKI
    let mut mgmt = ManagementConfig::default();
    mgmt.access.ssh = Some(SshServiceConfig {
        enabled: true,
        version: Some(1),
        ciphers: vec!["3des-cbc".to_string(), "arcfour".to_string()],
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
        access_mode: "ro".to_string(),
        client_filter: None,
    });
    mgmt.observability.snmp.trap_hosts.push(SnmpTrapHost {
        host: "198.51.100.99".to_string(),
        version: "2c".to_string(),
        credential: Some(SecretValue::new("public")),
        vrf: None,
    });
    mgmt.observability.snmp.v3_groups.push(SnmpV3Group {
        name: "NOAUTH_GRP".to_string(),
        security_level: SnmpV3SecurityLevel::NoAuthNoPriv,
        read_view: None,
        write_view: None,
        acl: None,
    });
    mgmt.observability.snmp.v3_users.push(SnmpV3User {
        username: "legacy_ops".to_string(),
        group: "NOAUTH_GRP".to_string(),
        auth_protocol: Some("md5".to_string()),
        auth_secret: Some(SecretValue::new("authpass")),
        priv_protocol: Some("des".to_string()),
        priv_secret: Some(SecretValue::new("privpass")),
        acl: None,
        localized_key: false,
    });
    mgmt.pki = Some(Box::new(PkiConfig {
        trustpoints: vec![PkiTrustpoint {
            name: "TP_LEGACY".to_string(),
            certificate_lines: pem_bundle.lines().map(ToOwned::to_owned).collect(),
            ..PkiTrustpoint::default()
        }],
        ssl_profiles: vec![TlsSslProfile {
            name: "LEGACY_TLS".to_string(),
            tls_versions: vec!["tls1.0".to_string()],
            cipher_list: Some("RC4-SHA:DES-CBC3-SHA".to_string()),
            certificate: None,
            key_file: None,
        }],
        applications: Vec::new(),
    }));
    dev.neutral.management = Some(Arc::new(mgmt));

    // Residual CLI for IKEv1/3DES/MD5/DH2 + MACsec weak cipher
    let orig_platform = dev.residual.source_platform;
    dev.residual = residual_from_cli(
        "\
crypto isakmp policy 10
 encr 3des
 hash md5
 group 2
crypto ipsec transform-set LEGACY_TS esp-3des esp-sha-hmac
mka policy LEGACY_MKA
 macsec-cipher-suite gcm-aes-128
",
    );
    dev.residual.source_platform = orig_platform;
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn crypto_posture_dialect_detection_and_multi_vendor_remediation_plans() {
    use hier_config_auditors::{
        CryptoPlanCoordination, CryptoRemediationDialect, detect_device_dialect,
        synthesize_crypto_remediation_plan,
    };

    // 1. Exercise CryptoComplianceProfile::parse, as_str, Display
    assert_eq!(
        CryptoComplianceProfile::parse("PCI-DSS-4.0"),
        Some(CryptoComplianceProfile::PciDss4)
    );
    assert_eq!(
        CryptoComplianceProfile::parse("nis2"),
        Some(CryptoComplianceProfile::Nis2)
    );
    assert_eq!(
        CryptoComplianceProfile::parse("fips-140-3"),
        Some(CryptoComplianceProfile::Fips140_3)
    );
    assert_eq!(
        CryptoComplianceProfile::parse("cnsa-2.0-pqc"),
        Some(CryptoComplianceProfile::Cnsa2Pqc)
    );
    assert_eq!(CryptoComplianceProfile::parse("unknown_profile"), None);
    assert_eq!(
        CryptoComplianceProfile::Cnsa2Pqc.to_string(),
        "CNSA-2.0-PQC"
    );

    // 2. Exercise CryptoRemediationDialect::from_platform, as_str, Display, detect_device_dialect
    assert_eq!(
        CryptoRemediationDialect::from_platform(Platform::CiscoIos).to_string(),
        "cisco_ios"
    );
    assert_eq!(
        CryptoRemediationDialect::from_platform(Platform::CiscoNxos).as_str(),
        "cisco_nxos"
    );
    assert_eq!(
        CryptoRemediationDialect::from_platform(Platform::AristaEos).as_str(),
        "arista_eos"
    );
    assert_eq!(
        CryptoRemediationDialect::from_platform(Platform::JuniperJunos).as_str(),
        "juniper_junos"
    );
    assert_eq!(
        CryptoRemediationDialect::from_platform(Platform::CiscoXr).as_str(),
        "cisco_xr"
    );
    assert_eq!(
        CryptoRemediationDialect::from_platform(Platform::FortinetFortios).as_str(),
        "fortinet_fortios"
    );
    assert_eq!(
        CryptoRemediationDialect::from_platform(Platform::Vyos).as_str(),
        "generic"
    );
    assert_eq!(CryptoRemediationDialect::PanOs.as_str(), "pan_os");

    // Provenance-based dialect detection for every syntax signature
    assert_eq!(
        detect_device_dialect(&dev_with_raw_provenance(
            "p1",
            "set network ike gateway gw1"
        )),
        CryptoRemediationDialect::PanOs
    );
    assert_eq!(
        detect_device_dialect(&dev_with_raw_provenance("j1", "set security ike policy p1")),
        CryptoRemediationDialect::JuniperJunos
    );
    assert_eq!(
        detect_device_dialect(&dev_with_raw_provenance(
            "f1",
            "config vpn ipsec phase1-interface"
        )),
        CryptoRemediationDialect::FortinetFortios
    );
    assert_eq!(
        detect_device_dialect(&dev_with_raw_provenance("x1", "ssh server v2")),
        CryptoRemediationDialect::CiscoXr
    );
    assert_eq!(
        detect_device_dialect(&dev_with_raw_provenance(
            "e1",
            "management api http-commands"
        )),
        CryptoRemediationDialect::AristaEos
    );
    assert_eq!(
        detect_device_dialect(&dev_with_raw_provenance("n1", "feature ssh")),
        CryptoRemediationDialect::CiscoNxos
    );
    assert_eq!(
        detect_device_dialect(&dev_with_raw_provenance("i1", "ip ssh version 2")),
        CryptoRemediationDialect::CiscoIos
    );
    assert_eq!(
        detect_device_dialect(&dev_with_raw_provenance("g1", "hostname unknown-box")),
        CryptoRemediationDialect::Generic
    );

    // 3. Empty findings -> empty remediation plan + clean assertion
    let empty_snap = NetworkSnapshot::new();
    let empty_plan = synthesize_crypto_remediation_plan(&empty_snap, &[]);
    assert!(empty_plan.is_empty());
    let clean_table = CryptoPostureQuestion::new().execute(&empty_snap);
    assert!(assert_crypto_posture_clean(&clean_table).passed);

    // 4. Build an expired synthetic PEM cert for PKI remediation stages
    let expired_der = synthetic_cert_der(
        "edge.invalid",
        0x17,
        "200101000000Z",
        0x17,
        "230101000000Z",
        &[1, 2, 840, 113_549, 1, 1, 4],
        der_rsa_spki(1024),
    );
    let pem = wrap_pem(&expired_der);

    // 5. Build 4 reciprocal peer pairs covering ALL 8 dialects:
    //    (CiscoIos <-> CiscoNxos), (AristaEos <-> JuniperJunos),
    //    (CiscoXr <-> FortinetFortios), (PanOs <-> Generic)
    let mut ios = dev_with_platform("d_ios", Platform::CiscoIos);
    add_full_weak_domains(
        &mut ios,
        Ipv4Addr::new(10, 10, 1, 1),
        Ipv4Addr::new(10, 10, 1, 2),
        65001,
        65002,
        &pem,
    );
    let mut nxos = dev_with_platform("d_nxos", Platform::CiscoNxos);
    add_full_weak_domains(
        &mut nxos,
        Ipv4Addr::new(10, 10, 1, 2),
        Ipv4Addr::new(10, 10, 1, 1),
        65002,
        65001,
        &pem,
    );

    let mut eos = dev_with_platform("d_eos", Platform::AristaEos);
    add_full_weak_domains(
        &mut eos,
        Ipv4Addr::new(10, 10, 2, 1),
        Ipv4Addr::new(10, 10, 2, 2),
        65003,
        65004,
        &pem,
    );
    let mut junos = dev_with_platform("d_junos", Platform::JuniperJunos);
    add_full_weak_domains(
        &mut junos,
        Ipv4Addr::new(10, 10, 2, 2),
        Ipv4Addr::new(10, 10, 2, 1),
        65004,
        65003,
        &pem,
    );

    let mut xr = dev_with_platform("d_xr", Platform::CiscoXr);
    add_full_weak_domains(
        &mut xr,
        Ipv4Addr::new(10, 10, 3, 1),
        Ipv4Addr::new(10, 10, 3, 2),
        65005,
        65006,
        &pem,
    );
    let mut fgt = dev_with_platform("d_fgt", Platform::FortinetFortios);
    add_full_weak_domains(
        &mut fgt,
        Ipv4Addr::new(10, 10, 3, 2),
        Ipv4Addr::new(10, 10, 3, 1),
        65006,
        65005,
        &pem,
    );

    let mut pan = dev_with_raw_provenance("d_pan", "set network ike gateway gw1\n");
    add_full_weak_domains(
        &mut pan,
        Ipv4Addr::new(10, 10, 4, 1),
        Ipv4Addr::new(10, 10, 4, 2),
        65007,
        65008,
        &pem,
    );
    let mut dev_gen = dev_with_platform("d_gen", Platform::Generic);
    add_full_weak_domains(
        &mut dev_gen,
        Ipv4Addr::new(10, 10, 4, 2),
        Ipv4Addr::new(10, 10, 4, 1),
        65008,
        65007,
        &pem,
    );

    // Unpaired single-device VPN/BGP/FHRP/MACsec fallback node
    let mut solo = dev_with_platform("d_solo", Platform::CiscoIos);
    add_full_weak_domains(
        &mut solo,
        Ipv4Addr::new(10, 10, 9, 1),
        Ipv4Addr::new(198, 51, 100, 9),
        65009,
        65099,
        &pem,
    );

    let snap = NetworkSnapshot::new()
        .with_device("d_ios", ios)
        .with_device("d_nxos", nxos)
        .with_device("d_eos", eos)
        .with_device("d_junos", junos)
        .with_device("d_xr", xr)
        .with_device("d_fgt", fgt)
        .with_device("d_pan", pan)
        .with_device("d_gen", dev_gen)
        .with_device("d_solo", solo);

    let q = CryptoPostureQuestion::new()
        .with_reference_epoch_secs(1_780_272_000)
        .with_cert_expiry_warning_days(30)
        .with_include_remediation(true);

    let result = q.execute_result(&snap);
    assert!(!result.findings.is_empty());
    assert!(!result.remediation_plan.is_empty());
    assert!(result.remediation_plan.peer_coordinated_plans >= 4);
    assert!(result.remediation_plan.single_device_plans >= 8);
    assert_eq!(
        result.remediation_plan.total_plans,
        result.remediation_plan.peer_coordinated_plans
            + result.remediation_plan.single_device_plans
    );

    // Verify helper methods on plans and stages
    let mut saw_peer = false;
    let mut saw_single = false;
    for plan in &result.remediation_plan.plans {
        match plan.coordination {
            CryptoPlanCoordination::PeerCoordinated => {
                saw_peer = true;
                assert_eq!(plan.coordination.as_str(), "peer_coordinated");
            }
            CryptoPlanCoordination::SingleDevice => {
                saw_single = true;
                assert_eq!(plan.coordination.as_str(), "single_device");
            }
        }
        for node in &plan.nodes {
            assert!(!plan.remediation_script_for_node(node).is_empty());
            assert!(!plan.rollback_script_for_node(node).is_empty());
        }
        for st in &plan.stages {
            for dc in &st.device_commands {
                assert!(!dc.remediation_cli().is_empty());
                assert!(!dc.rollback_cli().is_empty());
            }
        }
        for rb in &plan.rollback_stages {
            for dc in &rb.device_commands {
                assert!(!dc.cli().is_empty());
            }
        }
    }
    assert!(saw_peer && saw_single);

    // Exercise find_plan_for_finding, to_answer_table, execute_remediation_plan, and execute with remediation
    let matched = result
        .findings
        .iter()
        .filter(|f| result.remediation_plan.find_plan_for_finding(f).is_some())
        .count();
    assert!(matched > 0);

    let plan_table = result.remediation_plan.to_answer_table();
    assert_eq!(plan_table.len(), result.remediation_plan.total_plans);

    let exec_table = q.execute(&snap);
    assert!(!assert_crypto_posture_clean(&exec_table).passed);

    // Exercise min_severity + profiles + nodes filters
    let filtered_q = CryptoPostureQuestion::new()
        .with_nodes(vec!["d_ios".to_string(), "d_junos".to_string()])
        .with_profiles(vec![CryptoComplianceProfile::Fips140_3])
        .with_min_severity(FindingSeverity::High)
        .with_reference_epoch_secs(1_780_272_000);
    let filtered = filtered_q.execute_findings(&snap);
    assert!(!filtered.is_empty());
    assert!(filtered.iter().all(|f| {
        (f.node == "d_ios" || f.node == "d_junos")
            && f.compliance_profiles
                .contains(&CryptoComplianceProfile::Fips140_3)
            && matches!(
                f.severity,
                FindingSeverity::Critical | FindingSeverity::High
            )
    }));
}
