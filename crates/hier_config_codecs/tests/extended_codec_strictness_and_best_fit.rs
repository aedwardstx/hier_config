//! Integration tests for Plan #5 Phase 6:
//! 1. `ExtendedCodecAdapter` `RenderMode::Strict` enforcement + secret redaction.
//! 2. `LoweringOptions` parity (`ActiveOnly`, `retain_residual`, `retain_provenance`)
//!    across `BuiltInCodecAdapter` and `ExtendedCodecAdapter`.
//! 3. `detect_platform_best_fit_with_device` bounded `ForwardingOnly` ranking and
//!    lowered `DeviceConfig` reuse.

use hier_config_codecs::platform_detect::{
    DetectionConfidence, detect_platform_best_fit_with_device,
};
use hier_config_codecs::{CodecError, CodecRegistry, PlatformId, device_from_text, device_to_text};
use hier_config_core::Platform;
use hier_config_ir::{DeviceConfig, LoweringOptions, NeutralConfig, RenderMode};

const OC_ACL_JSON: &str = r#"{
  "openconfig-system:system": { "config": { "hostname": "oc-active" } },
  "openconfig-interfaces:interfaces": {
    "interface": [
      { "name": "eth0", "config": { "name": "eth0", "enabled": true } }
    ]
  },
  "openconfig-acl:acl": {
    "acl-sets": {
      "acl-set": [
        {
          "name": "ACTIVE_ACL",
          "type": "ACL_IPV4",
          "acl-entries": {
            "acl-entry": [
              {
                "sequence-id": 10,
                "actions": { "config": { "forwarding-action": "ACCEPT" } }
              }
            ]
          }
        },
        {
          "name": "DORMANT_ACL",
          "type": "ACL_IPV4",
          "acl-entries": {
            "acl-entry": [
              {
                "sequence-id": 10,
                "actions": { "config": { "forwarding-action": "DROP" } }
              }
            ]
          }
        }
      ]
    },
    "interfaces": {
      "interface": [
        {
          "id": "eth0",
          "ingress-acl-sets": {
            "ingress-acl-set": [{ "set-name": "ACTIVE_ACL", "type": "ACL_IPV4" }]
          }
        }
      ]
    }
  }
}"#;

#[test]
fn extended_codec_strict_rejects_unmodeled_residuals_with_redacted_samples() {
    let ios_cfg = "\
hostname r-strict
interface GigabitEthernet0/0
 ip address 10.1.2.3 255.255.255.0
unknown-vendor-knob key-string SUPER_SECRET_999
unknown-vendor-knob alpha 1
unknown-vendor-knob beta 2
unknown-vendor-knob gamma 3
unknown-vendor-knob delta 4
unknown-vendor-knob epsilon 5
";
    let dev = device_from_text("cisco_ios", ios_cfg, LoweringOptions::full())
        .expect("lower ios config with residuals");
    assert!(
        !dev.residual.is_empty(),
        "test fixture must produce non-empty residuals"
    );

    let registry = CodecRegistry::global();
    for target in ["palo_alto", "linux", "openconfig"] {
        let target_id = PlatformId::parse(target);
        let err = registry
            .emit_text(&target_id, &dev, RenderMode::Strict)
            .expect_err("Strict emit must reject non-empty residuals");
        let CodecError::UnmodeledVendorResiduals {
            source_platform,
            target_platform,
            residual_count,
            sample_lineages,
        } = &err
        else {
            panic!("expected CodecError::UnmodeledVendorResiduals for {target}, got {err:?}");
        };
        assert_eq!(*source_platform, Some(Platform::CiscoIos));
        assert_eq!(*target_platform, target_id);
        assert!(*residual_count >= 6);
        assert_eq!(sample_lineages.len(), 5);
        let rendered_err = err.to_string();
        assert!(!rendered_err.contains("SUPER_SECRET_999"));
        assert!(rendered_err.contains("<REDACTED>"));

        let audit_out = registry
            .emit_text(&target_id, &dev, RenderMode::AuditDropResidual)
            .expect("AuditDropResidual emit must succeed");
        assert!(audit_out.contains("10.1.2.3"));
    }
}

#[test]
fn extended_codec_clean_strict_and_parse_only_unsupported() {
    let mut clean_model = NeutralConfig::new();
    clean_model.set_hostname("fw-clean");
    for target in ["palo_alto", "linux", "openconfig"] {
        let out = device_to_text(
            &DeviceConfig::from_model(clean_model.clone()),
            target,
            RenderMode::Strict,
        )
        .unwrap_or_else(|e| panic!("Strict emit of clean device to {target} must succeed: {e}"));
        if target != "linux" {
            assert!(out.contains("fw-clean"));
        }
    }

    let err = CodecRegistry::global()
        .emit_text(
            &PlatformId::parse("cisco_asa"),
            &DeviceConfig::from_model(clean_model),
            RenderMode::Strict,
        )
        .expect_err("cisco_asa emit must remain unsupported");
    assert!(matches!(
        err,
        CodecError::UnsupportedOperation {
            operation: "emit",
            ..
        }
    ));
}

#[test]
fn registry_lower_text_honors_active_only_parity() {
    let ios_acl_cfg = "\
hostname r-active
ip access-list extended ACTIVE_ACL
 permit ip any any
ip access-list extended DORMANT_ACL
 permit ip 10.0.0.0 0.0.0.255 any
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip access-group ACTIVE_ACL in
";
    let ios_full =
        device_from_text("cisco_ios", ios_acl_cfg, LoweringOptions::full()).expect("ios full");
    assert!(
        ios_full
            .neutral
            .ipv4_acls_or_empty()
            .contains_key("ACTIVE_ACL")
    );
    assert!(
        ios_full
            .neutral
            .ipv4_acls_or_empty()
            .contains_key("DORMANT_ACL")
    );

    let ios_active = device_from_text("cisco_ios", ios_acl_cfg, LoweringOptions::active_only())
        .expect("ios active_only");
    assert!(
        ios_active
            .neutral
            .ipv4_acls_or_empty()
            .contains_key("ACTIVE_ACL")
    );
    assert!(
        !ios_active
            .neutral
            .ipv4_acls_or_empty()
            .contains_key("DORMANT_ACL"),
        "ActiveOnly must prune unreferenced ACL on built-in codec"
    );

    let oc_full = device_from_text("openconfig", OC_ACL_JSON, LoweringOptions::full())
        .expect("openconfig full");
    assert!(
        oc_full
            .neutral
            .ipv4_acls_or_empty()
            .contains_key("ACTIVE_ACL")
    );
    assert!(
        oc_full
            .neutral
            .ipv4_acls_or_empty()
            .contains_key("DORMANT_ACL")
    );

    let oc_active = device_from_text("openconfig", OC_ACL_JSON, LoweringOptions::active_only())
        .expect("openconfig active_only");
    assert!(
        oc_active
            .neutral
            .ipv4_acls_or_empty()
            .contains_key("ACTIVE_ACL")
    );
    assert!(
        !oc_active
            .neutral
            .ipv4_acls_or_empty()
            .contains_key("DORMANT_ACL"),
        "ActiveOnly must prune unreferenced ACL on extended openconfig codec"
    );
}

#[test]
fn registry_lower_text_honors_residual_and_provenance_parity() {
    let ios_res_cfg = "hostname r-res\nunknown-vendor-knob foo bar\n";
    let ios_with_res = device_from_text("cisco_ios", ios_res_cfg, LoweringOptions::full())
        .expect("ios with residual");
    assert!(!ios_with_res.residual.is_empty());

    let ios_no_res = device_from_text(
        "cisco_ios",
        ios_res_cfg,
        LoweringOptions::full().with_retain_residual(false),
    )
    .expect("ios without residual");
    assert!(
        ios_no_res.residual.is_empty(),
        "retain_residual: false must skip residual projection on built-in codec"
    );

    let pan_cfg = "set deviceconfig system hostname pan-prov\n";
    let linux_cfg = "hostname linux-prov\n";
    let eos_cfg = "hostname eos-prov\ninterface Ethernet1\n  description uplink\n";

    for (platform, cfg) in [
        ("arista_eos", eos_cfg),
        ("palo_alto", pan_cfg),
        ("linux", linux_cfg),
        ("openconfig", OC_ACL_JSON),
    ] {
        let with_prov = device_from_text(
            platform,
            cfg,
            LoweringOptions::full()
                .with_retain_residual(false)
                .with_retain_provenance(true),
        )
        .unwrap_or_else(|e| panic!("lower {platform} with provenance failed: {e}"));
        assert!(with_prov.residual.is_empty());
        assert_eq!(
            with_prov
                .provenance
                .as_ref()
                .and_then(|p| p.raw_config.as_deref()),
            Some(cfg),
            "retain_provenance: true must populate provenance.raw_config for {platform}"
        );

        let without_prov = device_from_text(
            platform,
            cfg,
            LoweringOptions::full().with_retain_provenance(false),
        )
        .unwrap_or_else(|e| panic!("lower {platform} without provenance failed: {e}"));
        assert!(
            without_prov.provenance.is_none(),
            "retain_provenance: false must keep provenance None for {platform}"
        );
    }
}

#[test]
fn detect_platform_best_fit_with_device_high_confidence_and_trial_reuse() {
    assert!(detect_platform_best_fit_with_device("   \n\t\n", LoweringOptions::full()).is_none());

    let eos_cfg = "\
! Command: show running-config
! device: leaf-01 (DCS-7280SR3-48YC8, EOS-4.34.9M)
!
hostname leaf-01
interface Ethernet1
   description uplink
   no switchport
   ip address 10.0.0.1/30
unknown-eos-knob foo bar
";
    let opts = LoweringOptions::full()
        .with_retain_residual(false)
        .with_retain_provenance(true);
    let (detection, device) = detect_platform_best_fit_with_device(eos_cfg, opts)
        .expect("high-confidence EOS detection must succeed");
    assert_eq!(detection.platform, Platform::AristaEos);
    assert_eq!(detection.confidence, DetectionConfidence::High);
    assert_eq!(device.neutral.hostname(), Some("leaf-01"));
    assert!(
        device.residual.is_empty(),
        "retain_residual=false must be honored"
    );
    assert_eq!(
        device
            .provenance
            .as_ref()
            .and_then(|p| p.raw_config.as_deref()),
        Some(eos_cfg),
        "retain_provenance=true must be honored"
    );

    let stripped_procurve = r#"hostname "sw-access-01"
interface 1/1
   disable
   name "UPLINK"
   exit
interface 1/2
   name "SERVER_A"
   exit
vlan 10
   name "DATA"
   untagged 1/1-1/2
   ip address 10.10.10.1 255.255.255.0
   exit
spanning-tree
spanning-tree mode rapid-pvst
"#;
    let (procurve_detection, procurve_device) =
        detect_platform_best_fit_with_device(stripped_procurve, LoweringOptions::full())
            .expect("stripped ProCurve detection must succeed");
    assert_eq!(procurve_detection.platform, Platform::HpProcurve);
    assert_eq!(procurve_detection.confidence, DetectionConfidence::High);
    assert_eq!(procurve_device.neutral.hostname(), Some("sw-access-01"));
    assert!(
        procurve_device
            .neutral
            .vlans()
            .is_some_and(|v| v.contains_key(&10))
    );

    let mut large_eos = String::from(
        "hostname leaf-large\n\
         vrf instance PROD\n\
         ip routing vrf PROD\n\
         interface Vxlan1\n\
            vxlan source-interface Loopback1\n\
            vxlan udp-port 4789\n\
            vxlan vlan 100 vni 10100\n\
            vxlan vrf PROD vni 50001\n",
    );
    for idx in 1..=200 {
        use std::fmt::Write as _;
        let _ = writeln!(
            large_eos,
            "interface Ethernet{idx}\n   description port-{idx}\n   switchport access vlan 100"
        );
    }
    large_eos.push_str(
        "interface Loopback99\n   description tail-beyond-sample\n   ip address 198.51.100.99/32\n",
    );

    let (large_detection, large_device) =
        detect_platform_best_fit_with_device(&large_eos, LoweringOptions::full())
            .expect("large stripped EOS detection must succeed");
    assert_eq!(large_detection.platform, Platform::AristaEos);
    assert_eq!(large_device.neutral.hostname(), Some("leaf-large"));
    assert!(
        large_device.neutral.interfaces.contains_key("Loopback99"),
        "returned DeviceConfig must lower the full config beyond the bounded ranking sample"
    );
}
