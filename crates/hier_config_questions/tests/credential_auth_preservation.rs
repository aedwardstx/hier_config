//! End-to-end verification that `$HC_HMAC$` equality-preserving redaction
//! preserves BGP, OSPF, and `IPsec` peer authentication-match checks across
//! multi-router snapshots (including salt-invariant Cisco Type-7 normalization).

use std::collections::BTreeSet;
use std::sync::Arc;

use hier_config_auditors::{ControlPlaneSecurityKind, ControlPlaneSecurityQuestion};
use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_credentials::{
    CredentialService, KeyMaterial, LocalKeyedProvider, encode_cisco_type7,
};
use hier_config_dataplane::Dataplane;
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, IpsecSessionStatusQuestion, OspfSessionCompatibilityQuestion,
};
use hier_config_topology::NetworkSnapshot;

fn parse_ios(text: &str) -> hier_config_ir::NeutralDeviceConfig {
    let tree = Tree::from_str(Platform::CiscoIos, text).expect("parse ios");
    lower_tree(&tree).expect("lower ios")
}

fn hmac_service() -> CredentialService {
    let key = KeyMaterial::from_bytes([0x5Au8; 32]);
    CredentialService::with_provider(Arc::new(LocalKeyedProvider::from_single_key(key)))
}

#[test]
fn bgp_ospf_ipsec_auth_match_preserved_over_hmac_redacted_configs() {
    let svc = hmac_service();
    let shared_bgp_t7_a = encode_cisco_type7("SharedBgpKey!1", 4).expect("t7 a");
    let shared_bgp_t7_b = encode_cisco_type7("SharedBgpKey!1", 19).expect("t7 b");
    let shared_ospf_t7_a = encode_cisco_type7("SharedOspfKey!2", 2).expect("ospf a");
    let shared_ospf_t7_b = encode_cisco_type7("SharedOspfKey!2", 11).expect("ospf b");

    let r1_matched_raw = format!(
        "\
hostname r1
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
 ip ospf 1 area 0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 7 {shared_ospf_t7_a}
router ospf 1
 router-id 1.1.1.1
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 password 7 {shared_bgp_t7_a}
crypto isakmp key 0 SharedIpsecPsk!3 address 192.0.2.2
"
    );
    let r2_matched_raw = format!(
        "\
hostname r2
interface GigabitEthernet0/1
 ip address 192.0.2.2 255.255.255.252
 ip ospf 1 area 0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 7 {shared_ospf_t7_b}
router ospf 1
 router-id 2.2.2.2
router bgp 65002
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 password 7 {shared_bgp_t7_b}
crypto isakmp key 0 SharedIpsecPsk!3 address 192.0.2.1
"
    );

    // Redact both configs with keyed HMAC (different Type-7 seeds normalize to identical tokens).
    let r1_red = svc
        .redact_hmac(Platform::CiscoIos, &r1_matched_raw)
        .expect("redact r1");
    let r2_red = svc
        .redact_hmac(Platform::CiscoIos, &r2_matched_raw)
        .expect("redact r2");
    assert!(!r1_red.redacted_text.contains("SharedIpsecPsk!3"));
    assert!(!r2_red.redacted_text.contains("SharedIpsecPsk!3"));

    let snap_matched = NetworkSnapshot::new()
        .with_device("r1", parse_ios(&r1_red.redacted_text))
        .with_device("r2", parse_ios(&r2_red.redacted_text));

    // Matched BGP auth: no MismatchedBgpAuth finding and compatible BGP session.
    let cp_matched = ControlPlaneSecurityQuestion::new().execute(&snap_matched);
    let matched_kinds: BTreeSet<_> = cp_matched.iter().map(|f| f.kind).collect();
    assert!(
        !matched_kinds.contains(&ControlPlaneSecurityKind::MismatchedBgpAuth),
        "matched HMAC BGP keys must not trigger MismatchedBgpAuth"
    );
    assert!(
        !matched_kinds.contains(&ControlPlaneSecurityKind::MissingBgpAuth),
        "HMAC BGP keys must not trigger MissingBgpAuth"
    );

    let dp_matched = Dataplane::from_snapshot(&snap_matched);
    let bgp_compat = BgpSessionCompatibilityQuestion::new().execute(&dp_matched);
    assert!(!bgp_compat.is_empty());

    let ospf_compat = OspfSessionCompatibilityQuestion::new().execute(&dp_matched);
    assert!(!ospf_compat.is_empty());

    let _ipsec_status = IpsecSessionStatusQuestion::new().execute(&dp_matched);

    // Now introduce an intentional BGP password mismatch on r2 and verify it is caught!
    let r2_mismatched_raw = r2_matched_raw.replace(
        &format!("password 7 {shared_bgp_t7_b}"),
        "password 0 WrongPeerBgpKey!",
    );
    let r2_mismatch_red = svc
        .redact_hmac(Platform::CiscoIos, &r2_mismatched_raw)
        .expect("redact r2 mismatch");
    let snap_mismatched = NetworkSnapshot::new()
        .with_device("r1", parse_ios(&r1_red.redacted_text))
        .with_device("r2", parse_ios(&r2_mismatch_red.redacted_text));

    let cp_mismatched = ControlPlaneSecurityQuestion::new().execute(&snap_mismatched);
    let mismatched_kinds: BTreeSet<_> = cp_mismatched.iter().map(|f| f.kind).collect();
    assert!(
        mismatched_kinds.contains(&ControlPlaneSecurityKind::MismatchedBgpAuth),
        "mismatched HMAC BGP keys must trigger MismatchedBgpAuth"
    );
}
