//! Comprehensive test suite for the Credential Redaction, Keyed Tokenization,
//! Authenticated Encryption, Key Rotation, `SecretRegistry`, and Deploy-Guard
//! engine (`hier_config_credentials`).

use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_credentials::{
    CredentialService, CryptoError, KeyMaterial, Keyring, LocalKeyedProvider,
    PLAIN_REDACTED_MARKER, PlaceholderKind, REDACTION_POLICY_VERSION, SecretCategory,
    SecretEncoding, SecretRegistry, decode_cisco_type7, decode_junos_type9, encode_cisco_type7,
    encode_junos_type9, extract_secret_spans, is_placeholder, parse_enc_token, parse_hmac_token,
    validate_deployable,
};

fn test_service_v1() -> CredentialService {
    let key = KeyMaterial::from_bytes([0x42u8; 32]);
    let provider = Arc::new(LocalKeyedProvider::from_single_key(key));
    CredentialService::with_provider(provider)
}

#[test]
fn cisco_type7_decode_encode_and_salt_invariance() {
    // Well-known public test vector: "cisco" with seed 02.
    assert_eq!(decode_cisco_type7("02050D480809").as_deref(), Some("cisco"));

    let plain = "LabBgpKey!2026";
    let enc_a = encode_cisco_type7(plain, 3).expect("encode seed 3");
    let enc_b = encode_cisco_type7(plain, 17).expect("encode seed 17");
    assert_ne!(enc_a, enc_b);
    assert_eq!(decode_cisco_type7(&enc_a).as_deref(), Some(plain));
    assert_eq!(decode_cisco_type7(&enc_b).as_deref(), Some(plain));

    let svc = test_service_v1();
    let cfg_a = format!("router bgp 65001\n neighbor 192.0.2.2 password 7 {enc_a}\n");
    let cfg_b = format!("router bgp 65001\n neighbor 192.0.2.2 password 7 {enc_b}\n");
    let cfg_clear = format!("router bgp 65001\n neighbor 192.0.2.2 password 0 {plain}\n");

    let red_a = svc.redact_hmac(Platform::CiscoIos, &cfg_a).expect("hmac a");
    let red_b = svc.redact_hmac(Platform::CiscoIos, &cfg_b).expect("hmac b");
    let red_clear = svc
        .redact_hmac(Platform::CiscoIos, &cfg_clear)
        .expect("hmac clear");

    let tok_a = red_a
        .redacted_text
        .split_whitespace()
        .last()
        .expect("tok a");
    let tok_b = red_b
        .redacted_text
        .split_whitespace()
        .last()
        .expect("tok b");
    let tok_c = red_clear
        .redacted_text
        .split_whitespace()
        .last()
        .expect("tok clear");

    assert_eq!(
        tok_a, tok_b,
        "different Type-7 seeds must produce identical HMAC"
    );
    assert_eq!(
        tok_a, tok_c,
        "Type-7 and cleartext of same secret must produce identical HMAC"
    );
    let parsed = parse_hmac_token(tok_a).expect("valid versioned hmac token");
    assert_eq!(parsed.key_version, Some(1));
    assert_eq!(parsed.digest_hex.len(), 32);

    // Changing either the password or the key must produce a distinct token.
    let cfg_diff = "router bgp 65001\n neighbor 192.0.2.2 password 0 DifferentSecret\n";
    let red_diff = svc
        .redact_hmac(Platform::CiscoIos, cfg_diff)
        .expect("hmac diff");
    let tok_diff = red_diff
        .redacted_text
        .split_whitespace()
        .last()
        .expect("tok diff");
    assert_ne!(tok_a, tok_diff);

    let other_svc = CredentialService::with_provider(Arc::new(
        LocalKeyedProvider::from_single_key(KeyMaterial::from_bytes([0x99u8; 32])),
    ));
    let red_other_key = other_svc
        .redact_hmac(Platform::CiscoIos, &cfg_clear)
        .expect("hmac other key");
    let tok_other_key = red_other_key
        .redacted_text
        .split_whitespace()
        .last()
        .expect("tok other key");
    assert_ne!(tok_a, tok_other_key);
}

#[test]
fn junos_type9_decode_encode_and_salt_invariance() {
    let plain = "JunosPeerAuth#99";
    let enc_a = encode_junos_type9(plain, 'Q').expect("encode salt Q");
    let enc_b = encode_junos_type9(plain, 'i').expect("encode salt i");
    assert_ne!(enc_a, enc_b);
    assert_eq!(decode_junos_type9(&enc_a).as_deref(), Some(plain));
    assert_eq!(decode_junos_type9(&enc_b).as_deref(), Some(plain));

    let svc = test_service_v1();
    let cfg_a = format!("set protocols bgp group ebgp authentication-key \"{enc_a}\"\n");
    let cfg_b = format!("set protocols bgp group ebgp authentication-key \"{enc_b}\"\n");
    let ios_peer = format!("router bgp 65002\n neighbor 192.0.2.1 password 0 {plain}\n");

    let red_a = svc
        .redact_hmac(Platform::JuniperJunos, &cfg_a)
        .expect("junos a");
    let red_b = svc
        .redact_hmac(Platform::JuniperJunos, &cfg_b)
        .expect("junos b");
    let red_ios = svc
        .redact_hmac(Platform::CiscoIos, &ios_peer)
        .expect("ios peer");

    assert_eq!(
        red_a.redacted_text, red_b.redacted_text,
        "different Junos $9$ salts must yield identical redacted output"
    );

    let junos_tok = red_a
        .redacted_text
        .split('"')
        .nth(1)
        .expect("quoted hmac token");
    let ios_tok = red_ios
        .redacted_text
        .split_whitespace()
        .last()
        .expect("ios hmac token");
    assert_eq!(
        junos_tok, ios_tok,
        "Junos $9$ and IOS cleartext of same password must yield identical $HC_HMAC$ token"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn multi_vendor_golden_redaction_and_zero_false_positives() {
    let svc = test_service_v1();
    let type7 = encode_cisco_type7("RouterSecret01", 5).expect("t7");
    let junos9 = encode_junos_type9("JunosSecret02", 'B').expect("j9");

    let cases: &[(Platform, &str, &[&str], &[&str])] = &[
        (
            Platform::CiscoIos,
            &format!(
                "\
hostname edge-ios-1
banner motd ^C
Authorized personnel only. Do not share password or secret info!
^C
interface GigabitEthernet0/1
 description Uplink to peer password-recovery-lab secret-vlan
 ip address 192.0.2.1 255.255.255.252
 ip ospf message-digest-key 1 md5 7 {type7}
 standby 10 authentication md5 key-string 0 HsrpKey10
enable secret 5 $1$abcd$efgh1234567890
username netops privilege 15 secret 0 AdminPass123
tacacs-server key 0 TacacsKey99
router bgp 65001
 neighbor 192.0.2.2 password 0 BgpPeerKey42
route-map EBGP_PASSWORD_FILTER permit 10
crypto isakmp key 0 IpsecPsk77 address 198.51.100.1
snmp-server community LabSnmpRo RO 10
"
            ),
            &[
                &type7,
                "HsrpKey10",
                "$1$abcd$efgh1234567890",
                "AdminPass123",
                "TacacsKey99",
                "BgpPeerKey42",
                "IpsecPsk77",
                "LabSnmpRo",
            ],
            &[
                "description Uplink to peer password-recovery-lab secret-vlan",
                "Authorized personnel only. Do not share password or secret info!",
                "route-map EBGP_PASSWORD_FILTER permit 10",
            ],
        ),
        (
            Platform::CiscoNxos,
            "\
hostname leaf-nxos-1
username admin password 5 $5$salt$nxoshashvalue role network-admin
snmp-server community NxosCommRw group network-admin
router bgp 65100
  neighbor 10.0.0.2
    password 3 NxosBgpKey33
",
            &["$5$salt$nxoshashvalue", "NxosCommRw", "NxosBgpKey33"],
            &["hostname leaf-nxos-1"],
        ),
        (
            Platform::CiscoXr,
            "\
hostname core-xr-1
username ops
 secret 5 $1$xr$hashvalue99
router bgp 65200
 neighbor 10.1.1.2
  password encrypted XrBgpPass88
snmp-server community XrCommRo RO
",
            &["$1$xr$hashvalue99", "XrBgpPass88", "XrCommRo"],
            &["hostname core-xr-1"],
        ),
        (
            Platform::AristaEos,
            "\
hostname spine-eos-1
username admin secret sha512 $6$eos$saltedhash
router bgp 65300
   neighbor 10.2.2.2 password 0 EosBgpKey55
snmp-server community EosSnmpRo ro
",
            &["$6$eos$saltedhash", "EosBgpKey55", "EosSnmpRo"],
            &["hostname spine-eos-1"],
        ),
        (
            Platform::JuniperJunos,
            &format!(
                "\
set system host-name fw-junos-1
set system login user ops authentication encrypted-password \"{junos9}\"
set protocols bgp group ext authentication-key \"{junos9}\"
set security ike policy ike-pol pre-shared-key ascii-text \"JunosIkePsk11\"
set snmp community JunosCommRo authorization read-only
"
            ),
            &[&junos9, "JunosIkePsk11", "JunosCommRo"],
            &["set system host-name fw-junos-1"],
        ),
        (
            Platform::FortinetFortios,
            "\
config system admin
    edit \"admin\"
        set password ENC SH2abcdef1234567890
    next
end
config vpn ipsec phase1-interface
    edit \"vpn-hq\"
        set psksecret ENC AAAA1111BBBB2222==
    next
end
config system snmp community
    edit 1
        set name FortiSnmpRo
    next
end
",
            &["SH2abcdef1234567890", "AAAA1111BBBB2222==", "FortiSnmpRo"],
            &["edit \"vpn-hq\""],
        ),
        (
            Platform::ArubaAoscx,
            "\
hostname sw-aoscx-1
user admin group administrators password plaintext AoscxAdmin99
radius-server host 192.0.2.50 key plaintext AoscxRadKey
snmp-server community AoscxCommRo
",
            &["AoscxAdmin99", "AoscxRadKey", "AoscxCommRo"],
            &["hostname sw-aoscx-1"],
        ),
        (
            Platform::HpProcurve,
            "\
hostname sw-procurve-1
snmp-server community ProcurveRo unrestricted
radius-server host 192.0.2.51 key ProcurveRadKey
",
            &["ProcurveRo", "ProcurveRadKey"],
            &["hostname sw-procurve-1"],
        ),
        (
            Platform::Vyos,
            "\
set system login user vyos authentication plaintext-password 'VyosUserPass'
set protocols ospf area 0 network 10.0.0.0/24
set interfaces ethernet eth0 ip ospf authentication md5 key-id 1 md5-key 'VyosOspfKey'
set vpn ipsec authentication psk site1 secret 'VyosVpnPsk'
set service snmp community VyosCommRo authorization ro
",
            &["VyosUserPass", "VyosOspfKey", "VyosVpnPsk", "VyosCommRo"],
            &["set protocols ospf area 0 network 10.0.0.0/24"],
        ),
    ];

    for &(platform, cfg, expected_scrubbed, expected_preserved) in cases {
        let res = svc.redact_hmac(platform, cfg).expect("redact_hmac");
        assert_eq!(res.redaction_policy_version, REDACTION_POLICY_VERSION);
        assert_eq!(res.key_version, Some(1));
        assert!(
            res.secrets_redacted >= expected_scrubbed.len(),
            "{platform:?} redacted {} < expected {}",
            res.secrets_redacted,
            expected_scrubbed.len()
        );
        for raw_secret in expected_scrubbed {
            assert!(
                !res.redacted_text.contains(raw_secret),
                "{platform:?} leaked raw secret '{raw_secret}' in:\n{}",
                res.redacted_text
            );
        }
        for kept in expected_preserved {
            assert!(
                res.redacted_text.contains(kept),
                "{platform:?} over-scrubbed non-secret line '{kept}'"
            );
        }

        // Scanning the redacted output must report clean=true (0 raw secrets) and deployable=false.
        let scan = svc.scan_raw_secrets(platform, &res.redacted_text);
        assert!(
            scan.clean,
            "{platform:?} still had {} raw secret(s) after redaction: {:?}",
            scan.raw_secret_count, scan.findings
        );
        assert!(
            !scan.deployable,
            "{platform:?} redacted config must not be deployable"
        );

        // Idempotency: running redact_hmac a second time must be a no-op.
        let res2 = svc
            .redact_hmac(platform, &res.redacted_text)
            .expect("second redact_hmac");
        assert_eq!(res2.secrets_redacted, 0);
        assert_eq!(res2.redacted_text, res.redacted_text);
    }
}

#[test]
fn multi_secret_per_line_snmpv3_and_multiline_pem_blocks() {
    let svc = test_service_v1();
    let cfg = "\
hostname gw-1
snmp-server user netops opsgrp v3 auth sha AuthSecret123 priv aes 128 PrivSecret456
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg0b5example1
234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ==
-----END RSA PRIVATE KEY-----
";

    let spans = extract_secret_spans(Platform::CiscoIos, cfg);
    assert_eq!(spans.len(), 3, "expected 2 SNMPv3 secrets + 1 PEM block");
    assert!(
        spans
            .iter()
            .any(|s| s.category == SecretCategory::VpnAndCrypto
                && s.encoding == SecretEncoding::Base64OrPem)
    );
    assert_eq!(
        spans
            .iter()
            .filter(|s| s.category == SecretCategory::ManagementAndTelemetry)
            .count(),
        2
    );

    let redacted = svc.redact_hmac(Platform::CiscoIos, cfg).expect("redact");
    assert!(!redacted.redacted_text.contains("AuthSecret123"));
    assert!(!redacted.redacted_text.contains("PrivSecret456"));
    assert!(!redacted.redacted_text.contains("MIIEpAIBAAKCAQEA"));
    assert!(
        redacted
            .redacted_text
            .contains("-----BEGIN RSA PRIVATE KEY-----")
    );
    assert!(
        redacted
            .redacted_text
            .contains("-----END RSA PRIVATE KEY-----")
    );

    let scan_raw = svc.scan_raw_secrets(Platform::CiscoIos, cfg);
    assert!(!scan_raw.clean);
    assert_eq!(scan_raw.raw_secret_count, 3);

    let scan_redacted = svc.scan_raw_secrets(Platform::CiscoIos, &redacted.redacted_text);
    assert!(scan_redacted.clean);
    assert!(!scan_redacted.deployable);
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn aead_encrypt_decrypt_tamper_rejection_and_key_rotation() {
    let key_v1 = KeyMaterial::from_bytes([0x11u8; 32]);
    let key_v2 = KeyMaterial::from_bytes([0x22u8; 32]);
    let keyring_v1 = Keyring::new(1, key_v1.clone()).expect("v1");
    let svc_v1 = CredentialService::with_provider(Arc::new(LocalKeyedProvider::new(keyring_v1)));

    let original = "\
hostname edge-1
username admin secret 0 TopSecretPass!
router bgp 65001
 neighbor 192.0.2.2 password 0 BgpAuthKey!
";

    let enc1 = svc_v1.encrypt(Platform::CiscoIos, original).expect("enc1");
    assert_eq!(enc1.secrets_encrypted, 2);
    assert_eq!(enc1.key_version, 1);
    assert!(!enc1.encrypted_text.contains("TopSecretPass!"));
    assert!(!enc1.encrypted_text.contains("BgpAuthKey!"));
    assert!(enc1.encrypted_text.contains("$HC_ENC$v1:"));

    // AEAD uses random CSPRNG nonces, so encrypting again produces distinct ciphertexts.
    let enc1_again = svc_v1
        .encrypt(Platform::CiscoIos, original)
        .expect("enc1 again");
    assert_ne!(enc1.encrypted_text, enc1_again.encrypted_text);

    // Idempotency: re-encrypting already-encrypted text encrypts 0 new secrets.
    let enc_idempotent = svc_v1
        .encrypt(Platform::CiscoIos, &enc1.encrypted_text)
        .expect("idempotent");
    assert_eq!(enc_idempotent.secrets_encrypted, 0);
    assert_eq!(enc_idempotent.encrypted_text, enc1.encrypted_text);

    // Decrypt restores byte-for-byte original config and populates SecretRegistry.
    let dec1 = svc_v1.decrypt(&enc1.encrypted_text).expect("dec1");
    assert_eq!(dec1.secrets_decrypted, 2);
    assert_eq!(dec1.decrypted_text, original);
    assert_eq!(svc_v1.registry().len(), 2);

    // Debug / Display of DecryptionResult, KeyMaterial, and SecretRegistry never leak secrets.
    let dec_debug = format!("{dec1:?}");
    assert!(!dec_debug.contains("TopSecretPass!"));
    assert!(!dec_debug.contains("BgpAuthKey!"));
    assert!(dec_debug.contains(PLAIN_REDACTED_MARKER));

    let reg_debug = format!("{:?}", svc_v1.registry());
    let reg_display = format!("{}", svc_v1.registry());
    assert!(!reg_debug.contains("TopSecretPass!"));
    assert!(!reg_display.contains("BgpAuthKey!"));
    assert!(reg_debug.contains("count: 2"));
    assert_eq!(
        svc_v1
            .registry()
            .scrub_text("leak TopSecretPass! and BgpAuthKey!"),
        "leak <REDACTED> and <REDACTED>"
    );

    let key_debug = format!("{key_v1:?}");
    assert!(key_debug.contains(PLAIN_REDACTED_MARKER));

    // Tamper rejection: flipping a character in the ciphertext/tag must fail authentication.
    let token = enc1
        .encrypted_text
        .split_whitespace()
        .find(|tok| tok.starts_with("$HC_ENC$"))
        .expect("enc token");
    let parsed = parse_enc_token(token).expect("parse enc token");
    let mut tampered_ct = parsed.ciphertext_tag_b64.clone();
    let replacement = if tampered_ct.ends_with('A') { 'B' } else { 'A' };
    tampered_ct.pop();
    tampered_ct.push(replacement);
    let tampered_token = format!(
        "$HC_ENC$v{}:{}:{tampered_ct}",
        parsed.key_version, parsed.nonce_b64
    );
    let tampered_cfg = enc1.encrypted_text.replace(token, &tampered_token);
    assert_eq!(
        svc_v1.decrypt(&tampered_cfg),
        Err(CryptoError::AuthenticationFailed)
    );

    // Key rotation (v1 -> v2): seals new ciphertexts as v2 while decrypting both v1 and v2.
    let mut rotated_keyring = Keyring::new(1, key_v1).expect("v1");
    rotated_keyring.rotate(2, key_v2).expect("rotate to v2");
    assert_eq!(rotated_keyring.current_version(), 2);
    assert_eq!(rotated_keyring.versions(), vec![1, 2]);

    let svc_v2 =
        CredentialService::with_provider(Arc::new(LocalKeyedProvider::new(rotated_keyring)));
    let enc2 = svc_v2.encrypt(Platform::CiscoIos, original).expect("enc2");
    assert_eq!(enc2.key_version, 2);
    assert!(enc2.encrypted_text.contains("$HC_ENC$v2:"));

    // Both v1 and v2 ciphertexts decrypt seamlessly under svc_v2.
    assert_eq!(
        svc_v2
            .decrypt(&enc1.encrypted_text)
            .expect("v2 decrypts v1")
            .decrypted_text,
        original
    );
    assert_eq!(
        svc_v2
            .decrypt(&enc2.encrypted_text)
            .expect("v2 decrypts v2")
            .decrypted_text,
        original
    );

    // Unknown key version rejected cleanly.
    let unknown_ver_cfg = enc1.encrypted_text.replace("$HC_ENC$v1:", "$HC_ENC$v99:");
    assert_eq!(
        svc_v2.decrypt(&unknown_ver_cfg),
        Err(CryptoError::UnknownKeyVersion(99))
    );
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn deploy_guard_and_fail_closed_behavior() {
    let plain_svc = CredentialService::new_plain();
    let cfg = "hostname r1\nusername admin secret 0 ClearPass\n";

    // Fail-closed: keyed operations reject when no provider is configured.
    assert!(matches!(
        plain_svc.redact_hmac(Platform::CiscoIos, cfg),
        Err(CryptoError::ProviderUnavailable(_))
    ));
    assert!(matches!(
        plain_svc.encrypt(Platform::CiscoIos, cfg),
        Err(CryptoError::ProviderUnavailable(_))
    ));
    assert!(matches!(
        plain_svc.decrypt("username admin secret $HC_ENC$v1:AAAA:BBBB"),
        Err(CryptoError::ProviderUnavailable(_))
    ));

    // Plain redaction works with zero keys.
    let plain_red = plain_svc.redact_plain(Platform::CiscoIos, cfg);
    assert_eq!(plain_red.secrets_redacted, 1);
    assert!(plain_red.redacted_text.contains(PLAIN_REDACTED_MARKER));

    // Hard deploy guard rejects every placeholder grammar.
    for (sample, expected_kind) in [
        (
            "neighbor 1.1.1.1 password $HC_HMAC$v1:0123456789abcdef0123456789abcdef",
            PlaceholderKind::Hmac,
        ),
        (
            "neighbor 1.1.1.1 password $HC_ENC$v1:AAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBB",
            PlaceholderKind::Encrypted,
        ),
        (
            "neighbor 1.1.1.1 password $HC_REF$secret/bgp|v2[key]",
            PlaceholderKind::VaultRef,
        ),
        (
            "neighbor 1.1.1.1 password <REDACTED>",
            PlaceholderKind::Redacted,
        ),
        (
            "neighbor 1.1.1.1 password $HC_REDACTED$",
            PlaceholderKind::Redacted,
        ),
    ] {
        let err = validate_deployable(sample).expect_err("must block placeholder");
        assert_eq!(err.matches.len(), 1);
        assert_eq!(err.matches[0].kind, expected_kind);
        assert!(is_placeholder(
            sample.split_whitespace().last().expect("tok")
        ));
    }

    // Hydrated config with zero placeholders passes deploy guard.
    assert!(validate_deployable(cfg).is_ok());

    // Empty registry fast-path and version monotonicity.
    let reg = SecretRegistry::new();
    assert!(reg.is_empty());
    assert_eq!(reg.version(), 0);
    reg.register("<REDACTED>");
    assert!(reg.is_empty(), "placeholders must not be registered");
    reg.register("ActualSecret");
    assert_eq!(reg.len(), 1);
    assert_eq!(reg.version(), 1);
    reg.clear();
    assert!(reg.is_empty());
    assert_eq!(reg.version(), 2);
}

#[test]
fn detached_hmac_and_sha256_helpers_sign_and_detect_tampering() {
    assert_eq!(
        hier_config_credentials::sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let key = KeyMaterial::from_bytes([7u8; 32]);
    let other = KeyMaterial::from_bytes([8u8; 32]);
    let tag = hier_config_credentials::hmac_sha256_hex(&key, b"ctx:v1", b"payload");
    assert_eq!(tag.len(), 64);
    assert!(hier_config_credentials::verify_hmac_sha256_hex(
        &key, b"ctx:v1", b"payload", &tag
    ));
    assert!(!hier_config_credentials::verify_hmac_sha256_hex(
        &key,
        b"ctx:v1",
        b"payload!",
        &tag
    ));
    assert!(!hier_config_credentials::verify_hmac_sha256_hex(
        &key, b"ctx:v2", b"payload", &tag
    ));
    assert!(!hier_config_credentials::verify_hmac_sha256_hex(
        &other, b"ctx:v1", b"payload", &tag
    ));
}
