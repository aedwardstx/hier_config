//! Declarative scenario coverage hooks for `hier_config_credentials`
//! (multi-vendor secret extraction, reversible normalization, keyed HMAC
//! redaction, AEAD encrypt/decrypt + key rotation, token parsing/deploy-guard,
//! and non-disclosing `SecretRegistry` scrubbing).

use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_credentials::crypto::{
    CryptoError, KeyMaterial, Keyring, LocalKeyedProvider, SecretCryptoProvider,
};
use hier_config_credentials::extractor::extract_secret_spans;
use hier_config_credentials::normalizer::{
    SecretEncoding, decode_cisco_type7, decode_junos_type9, encode_cisco_type7, encode_junos_type9,
    normalize_secret,
};
use hier_config_credentials::registry::SecretRegistry;
use hier_config_credentials::service::CredentialService;
use hier_config_credentials::tokens::{
    PLAIN_REDACTED_MARKER, PlaceholderKind, find_placeholders, format_enc_token, format_hmac_token,
    is_placeholder, parse_enc_token, parse_hmac_token, validate_deployable,
};

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn credentials_tokens_normalizer_registry_and_crypto_hooks() {
    // 1. Token formatting, parsing, placeholder detection, and deployability guard.
    let hmac_tok = format_hmac_token(1, &[0xAB; 32]);
    assert!(is_placeholder(&hmac_tok));
    let parsed_hmac = parse_hmac_token(&hmac_tok).expect("parse hmac");
    assert_eq!(parsed_hmac.key_version, Some(1));
    assert!(parse_hmac_token("not-a-token").is_none());
    assert!(parse_hmac_token("$HC_HMAC$v0:abcd").is_none());

    let enc_tok = format_enc_token(2, "nonce_b64", "ct_tag_b64");
    assert!(is_placeholder(&enc_tok));
    let parsed_enc = parse_enc_token(&enc_tok).expect("parse enc");
    assert_eq!(parsed_enc.key_version, 2);
    assert!(parse_enc_token("not-enc").is_none());
    assert!(parse_enc_token("$HC_ENC$v1:onlyonepart").is_none());

    assert!(is_placeholder(PLAIN_REDACTED_MARKER));
    assert!(is_placeholder("$HC_REF$vault/path/key"));
    assert!(!is_placeholder("plain-value"));

    let mixed_cfg = format!(
        "username admin secret {hmac_tok}\nneighbor 192.0.2.2 password {enc_tok}\nsnmp-server community $HC_REF$vault/snmp ro\nkey-string {PLAIN_REDACTED_MARKER}\n"
    );
    let matches = find_placeholders(&mixed_cfg);
    assert_eq!(matches.len(), 4);
    assert_eq!(matches[0].kind, PlaceholderKind::Hmac);
    assert_eq!(matches[1].kind, PlaceholderKind::Encrypted);
    assert_eq!(matches[2].kind, PlaceholderKind::VaultRef);
    assert_eq!(matches[3].kind, PlaceholderKind::Redacted);
    let deploy_err = validate_deployable(&mixed_cfg).expect_err("placeholders block deploy");
    assert!(!deploy_err.to_string().is_empty());
    assert!(validate_deployable("hostname clean-rtr\ninterface Loopback0\n").is_ok());

    // 2. Reversible normalizer: Cisco Type-7 and Junos $9$ round-trips + invalid inputs.
    let t7_a = encode_cisco_type7("SyntheticKey!123", 3).expect("encode t7 a");
    let t7_b = encode_cisco_type7("SyntheticKey!123", 17).expect("encode t7 b");
    assert_ne!(t7_a, t7_b);
    assert_eq!(
        decode_cisco_type7(&t7_a).as_deref(),
        Some("SyntheticKey!123")
    );
    assert_eq!(
        decode_cisco_type7(&t7_b).as_deref(),
        Some("SyntheticKey!123")
    );
    assert!(decode_cisco_type7("zz").is_none());
    assert!(decode_cisco_type7("012").is_none());
    assert_eq!(
        normalize_secret(&t7_a, SecretEncoding::CiscoType7),
        normalize_secret(&t7_b, SecretEncoding::CiscoType7)
    );

    let j9_a = encode_junos_type9("JunosSecret!42", 'a').expect("encode j9 a");
    let j9_b = encode_junos_type9("JunosSecret!42", 'z').expect("encode j9 b");
    assert_eq!(decode_junos_type9(&j9_a).as_deref(), Some("JunosSecret!42"));
    assert_eq!(decode_junos_type9(&j9_b).as_deref(), Some("JunosSecret!42"));
    assert!(decode_junos_type9("not-junos9").is_none());
    assert_eq!(
        normalize_secret(&j9_a, SecretEncoding::JunosType9),
        normalize_secret(&j9_b, SecretEncoding::JunosType9)
    );
    assert_eq!(
        normalize_secret("clear-pass", SecretEncoding::Cleartext),
        b"clear-pass"
    );

    // 3. SecretRegistry non-disclosing behavior, versioning, and longest-first scrubbing.
    let reg = SecretRegistry::default();
    assert!(reg.is_empty());
    reg.register("");
    reg.register(PLAIN_REDACTED_MARKER);
    assert!(reg.is_empty());
    reg.register("ShortSec");
    reg.register("ShortSecLonger");
    reg.register_many(["AnotherSec", "ShortSec"]);
    assert_eq!(reg.len(), 3);
    assert!(reg.version() >= 2);
    let dbg_str = format!("{reg:?} {reg}");
    assert!(!dbg_str.contains("ShortSec"));
    let scrubbed = reg.scrub_text("log: ShortSecLonger and AnotherSec");
    assert!(!scrubbed.contains("ShortSec"));
    assert!(!scrubbed.contains("AnotherSec"));
    reg.clear();
    assert!(reg.is_empty());

    // 4. KeyMaterial, Keyring rotation & errors, LocalKeyedProvider batch ops.
    let k1 = KeyMaterial::from_bytes([0x11u8; 32]);
    let k2 = KeyMaterial::from_bytes([0x22u8; 32]);
    assert!(Keyring::new(0, k1.clone()).is_err());
    let mut ring = Keyring::new(1, k1.clone()).expect("ring v1");
    assert!(ring.clone().with_key(0, k2.clone()).is_err());
    assert!(ring.rotate(1, k2.clone()).is_err());
    ring.rotate(2, k2).expect("rotate to v2");
    assert_eq!(ring.current_version(), 2);
    assert_eq!(ring.versions(), vec![1, 2]);
    let _ = format!("{ring:?}");

    let prov_v1 = LocalKeyedProvider::from_single_key(k1);
    let ct_v1 = prov_v1.encrypt_batch(&[b"rotated-secret"]).expect("enc v1");
    let prov_rot = LocalKeyedProvider::new(ring);
    let pt_v1 = prov_rot
        .decrypt_batch(&[ct_v1[0].as_str()])
        .expect("dec v1 with rotated ring");
    assert_eq!(pt_v1[0], b"rotated-secret");
    // Tampered token and unknown key version must fail closed.
    let tampered = format!("{}X", &ct_v1[0][..ct_v1[0].len() - 1]);
    assert!(prov_rot.decrypt_batch(&[tampered.as_str()]).is_err());
    assert!(matches!(
        prov_rot.decrypt_batch(&["$HC_ENC$v99:AAAA:BBBB"]),
        Err(CryptoError::UnknownKeyVersion(99) | CryptoError::InvalidCiphertext)
    ));
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn credentials_multivendor_extractor_and_service_lifecycle_hooks() {
    let t7 = encode_cisco_type7("IosSharedPass1", 5).expect("t7");
    let j9 = encode_junos_type9("JunosSharedPass1", 'm').expect("j9");

    let ios_cfg = format!(
        "\
hostname ios-r1
!
banner motd ^
Authorized access only. password hint: none
^
enable secret 5 $1$abcd$0123456789abcdef012345
username ops privilege 15 secret 0 ClearAdminPass!
username ops2 password 7 {t7}
snmp-server community PublicRo RO
snmp-server community PrivateRw RW
snmp-server host 192.0.2.50 version 2c TrapSecret99
tacacs-server key 0 TacacsKey!
radius server RAD1
 key 0 RadiusKey!
crypto isakmp key 0 IpsecPsk! address 192.0.2.2
router bgp 65001
 neighbor 192.0.2.2 password 7 {t7}
interface GigabitEthernet0/1
 ip ospf authentication-key 0 OspfSimpleKey
 ip ospf message-digest-key 1 md5 7 {t7}
 standby 1 authentication md5 key-string 0 HsrpKey!
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAsyntheticPrivateKeyBodyForUnitTestingOnly1234567890
-----END RSA PRIVATE KEY-----
"
    );

    let junos_cfg = format!(
        "\
set system login user admin authentication encrypted-password \"$6$salt$hashvalue123456\"
set protocols bgp group EXT authentication-key \"{j9}\"
set security ike policy IKE_POL pre-shared-key ascii-text \"{j9}\"
set snmp community PublicJunos authorization read-only
set system radius-server 192.0.2.60 secret \"{j9}\"
set system tacplus-server 192.0.2.61 secret \"{j9}\"
"
    );

    let fortios_cfg = "\
config system admin
    edit \"admin\"
        set password ENC SH2SyntheticEncryptedFortiPass1234567890
    next
end
config vpn ipsec phase1-interface
    edit \"VPN1\"
        set psksecret ENC SyntheticFortiPsk1234567890
    next
end
config router bgp
    config neighbor
        edit \"192.0.2.2\"
            set password ENC SyntheticFortiBgpPass123456
        next
    end
end
";

    let panos_cfg = "\
set mgt-config users admin phash $1$synthetic$panoshashvalue123
set network ike gateway GW1 authentication pre-shared-key key -AQ==SyntheticPanPsk123
set network virtual-router default protocol bgp peer-group PG1 peer P1 authentication-profile AP1
";

    let vyos_cfg = "\
set system login user vyos authentication plaintext-password 'VyosPlainPass!'
set protocols bgp 65001 neighbor 192.0.2.2 password 'VyosBgpPass!'
set vpn ipsec authentication psk PEER1 secret 'VyosIpsecPsk!'
set service snmp community VyosRo authorization ro
";

    let huawei_cfg = "\
local-user admin password irreversible-cipher $1c$synthetic$huaweihash123
snmp-agent community read cipher HuaweiSnmpRo!
bgp 65001
 peer 192.0.2.2 password simple HuaweiBgpKey!
";

    // Plain service: fail closed on keyed ops, succeed on redact_plain & scan_raw_secrets.
    let plain_svc = CredentialService::new_plain();
    assert!(!plain_svc.has_provider());
    assert!(matches!(
        plain_svc.redact_hmac(Platform::CiscoIos, &ios_cfg),
        Err(CryptoError::ProviderUnavailable(_))
    ));
    assert!(matches!(
        plain_svc.encrypt(Platform::CiscoIos, &ios_cfg),
        Err(CryptoError::ProviderUnavailable(_))
    ));
    assert!(matches!(
        plain_svc.decrypt("$HC_ENC$v1:a:b"),
        Err(CryptoError::ProviderUnavailable(_))
    ));

    let samples = [
        (Platform::CiscoIos, ios_cfg.as_str()),
        (Platform::JuniperJunos, junos_cfg.as_str()),
        (Platform::FortinetFortios, fortios_cfg),
        (Platform::Generic, panos_cfg),
        (Platform::Vyos, vyos_cfg),
        (Platform::HuaweiVrp, huawei_cfg),
    ];

    let reg = Arc::new(SecretRegistry::new());
    let prov = Arc::new(LocalKeyedProvider::from_single_key(
        KeyMaterial::from_bytes([0x5Au8; 32]),
    ));
    let keyed_svc = CredentialService::with_provider_and_registry(prov, Arc::clone(&reg));
    assert!(keyed_svc.has_provider());
    assert!(keyed_svc.registry().is_empty());

    for (plat, text) in samples {
        let spans = extract_secret_spans(plat, text);
        assert!(!spans.is_empty(), "expected secret spans on {plat:?}");

        let scan_raw = keyed_svc.scan_raw_secrets(plat, text);
        assert!(!scan_raw.clean);
        assert!(scan_raw.deployable);

        let plain_res = plain_svc.redact_plain(plat, text);
        assert!(plain_res.secrets_redacted > 0);
        // Plain redaction is idempotent.
        let plain_again = plain_svc.redact_plain(plat, &plain_res.redacted_text);
        assert_eq!(plain_again.secrets_redacted, 0);

        let hmac_res = keyed_svc.redact_hmac(plat, text).expect("redact hmac");
        assert!(hmac_res.secrets_redacted > 0);
        let scan_hmac = keyed_svc.scan_raw_secrets(plat, &hmac_res.redacted_text);
        assert!(
            scan_hmac.clean,
            "hmac output should have no raw secrets on {plat:?}"
        );
        assert!(!scan_hmac.deployable);

        let enc_res = keyed_svc.encrypt(plat, text).expect("encrypt");
        assert!(enc_res.secrets_encrypted > 0);
        let dec_res = keyed_svc.decrypt(&enc_res.encrypted_text).expect("decrypt");
        assert_eq!(dec_res.decrypted_text, text);
        let dbg = format!("{dec_res:?}");
        assert!(dbg.contains(PLAIN_REDACTED_MARKER));
    }

    // Empty / clean config paths (zero secrets -> skip crypto provider).
    let clean = "hostname clean-rtr\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\n";
    assert_eq!(
        keyed_svc
            .redact_hmac(Platform::CiscoIos, clean)
            .expect("clean hmac")
            .secrets_redacted,
        0
    );
    assert_eq!(
        keyed_svc
            .encrypt(Platform::CiscoIos, clean)
            .expect("clean enc")
            .secrets_encrypted,
        0
    );
    assert_eq!(
        keyed_svc
            .decrypt(clean)
            .expect("clean dec")
            .secrets_decrypted,
        0
    );
    assert_eq!(
        plain_svc
            .redact_plain(Platform::CiscoIos, clean)
            .secrets_redacted,
        0
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn palo_alto_ion_and_aaa_snmp_codecs_hooks() {
    use hier_config_codecs::aaa_snmp_codecs::{emit_cisco_aaa_snmp, emit_junos_aaa_snmp};
    use hier_config_codecs::lower_tree;
    use hier_config_codecs::palo_alto_ion_codecs::{
        parse_palo_alto_ion_config, parse_palo_alto_ion_site, parse_palo_alto_ion_yaml_value,
    };
    use hier_config_core::{Driver, Tree};

    // 1. Prisma SD-WAN ION YAML/JSON site parsing (interfaces, VRFs, static routes, BGP,
    //    route-maps, prefix-lists, zones, security policies, NAT, path/QoS, NTP/DNS/SNMP).
    let ion_yaml = "\
type: prisma_sdwan_site
sites:
  Branch-01:
    description: Synthetic branch site
    vrf_contexts:
      CORP:
        description: Corporate VRF
    elements:
      ion-branch-01:
        model_name: ion 3000
        interfaces:
          controller 1:
            description: Primary WAN
            used_for: public
            ipv4_config:
              type: static
              static_config:
                address: 192.0.2.2/30
            mtu: 1500
            admin_up: true
          lan 1:
            description: Branch LAN
            used_for: lan
            vrf_context_id: CORP
            ipv4_config:
              type: static
              static_config:
                address: 198.51.100.1/24
            ipv6_config:
              type: static
              static_config:
                address: 2001:db8:10::1/64
            admin_up: true
          lan 1.100:
            type: subinterface
            sub_interface:
              vlan_id: 100
            ipv4_config:
              type: static
              static_config:
                address: 203.0.113.1/24
            admin_up: true
        routing:
          static:
            r_default:
              destination_prefix: 0.0.0.0/0
              nexthops:
                - nexthop_ip: 192.0.2.1
                  nexthop_interface_id: controller 1
                  admin_distance: 10
            r_vrf:
              destination_prefix: 10.200.0.0/16
              vrf_context_id: CORP
              nexthops:
                - nexthop_ip: 198.51.100.254
                - nexthop_interface_id: lan 1
          bgp:
            global_config:
              local_as_num: 65010
              router_id: 192.0.2.2
              maximum_paths: 4
              prefixes_to_adv_to_wan:
                - 198.51.100.0/24
            peers:
              hub1:
                peer_ip: 192.0.2.1
                remote_as_num: 65001
                description: Hub peer
                shutdown: false
                route_map_in_id: RM_IN
                route_map_out_id: RM_OUT
                update_source: controller 1
                advertise_default_route: true
                vrf_context_id: CORP
          route_maps:
            RM_IN:
              route_map_entries:
                - order: 10
                  permit: true
                  match:
                    ip_prefix_list_id: PL_CORP
                    community_list_id: CL_1
                    as_path_id: AP_1
                  set:
                    local_preference: 200
                    metric: 50
                    tag: 100
                    ip_next_hop: 192.0.2.1
                    as_path_prepend: '65010 65010'
                    community: '65010:100'
                    additive_community: true
                - order: 20
                  permit: false
                  continue_entry: 30
                  set:
                    community: '65010:200'
                    additive_community: false
          extra_unmodeled_knob: enabled
        ntp:
          servers:
            - host: 192.0.2.123
        dns:
          servers:
            - 192.0.2.53
        snmp:
          v2_config:
            enabled: true
            snmp_community: public
        syslog:
          servers:
            - server_ip: 192.0.2.151
";

    let val = parse_palo_alto_ion_yaml_value(ion_yaml).expect("parse ion yaml value");
    assert!(val.is_object());
    let site = parse_palo_alto_ion_site(ion_yaml).expect("parse ion site");
    assert!(!site.devices.is_empty());
    let cfg = parse_palo_alto_ion_config(ion_yaml);
    assert!(!cfg.interfaces.is_empty());
    assert!(!cfg.routing.bgp_processes.is_empty());
    assert!(!cfg.routing.static_routes.is_empty());
    assert!(!cfg.route_policies().is_empty());

    // Edge paths on empty input.
    let _ = parse_palo_alto_ion_yaml_value("");
    let _ = parse_palo_alto_ion_site("");

    // 2. Cisco & Junos AAA / SNMP codecs round-trip (lower + emit).
    let cisco_aaa_cli = "\
aaa new-model
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
aaa accounting exec default start-stop group tacacs+
tacacs server TAC1
 address ipv4 192.0.2.60
 key 0 SyntheticTacKey
radius server RAD1
 address ipv4 192.0.2.61 auth-port 1812 acct-port 1813
 key 0 SyntheticRadKey
snmp-server community PublicRo RO 10
snmp-server community PrivateRw RW
snmp-server location SyntheticLab
snmp-server contact noc@example.com
snmp-server host 192.0.2.70 version 2c TrapComm
snmp-server group V3GRP v3 priv read V3VIEW
snmp-server user v3ops V3GRP v3 auth sha SyntheticAuth priv aes 256 SyntheticPriv
";
    let cisco_tree = Tree::from_str(Platform::CiscoIos, cisco_aaa_cli).expect("parse cisco aaa");
    let cisco_dev = lower_tree(&cisco_tree).expect("lower cisco aaa");
    let mut emitted_cisco = Tree::new(Driver::for_platform(Platform::CiscoIos));
    emit_cisco_aaa_snmp(&mut emitted_cisco, &cisco_dev.neutral).expect("emit cisco aaa/snmp");
    assert!(!emitted_cisco.all_children(emitted_cisco.root).is_empty());

    let junos_aaa_cli = "\
set system authentication-order [ tacplus password ]
set system tacplus-server 192.0.2.60 secret SyntheticTacKey
set system radius-server 192.0.2.61 secret SyntheticRadKey
set snmp location SyntheticLab
set snmp contact noc@example.com
set snmp community PublicRo authorization read-only
set snmp trap-group TRAPS targets 192.0.2.70
";
    let junos_tree =
        Tree::from_str(Platform::JuniperJunos, junos_aaa_cli).expect("parse junos aaa");
    let junos_dev = lower_tree(&junos_tree).expect("lower junos aaa");
    let mut emitted_junos = Tree::new(Driver::for_platform(Platform::JuniperJunos));
    emit_junos_aaa_snmp(&mut emitted_junos, &junos_dev.neutral).expect("emit junos aaa/snmp");
    assert!(!emitted_junos.all_children(emitted_junos.root).is_empty());
}
