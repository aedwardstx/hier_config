//! Closed-loop cross-vendor translation proofs (`Platform A -> Platform B`):
//! - `UndefinedReferencesQuestion == 0` on every translated target device
//! - `RenderMode::Strict` fail-closed negative tests (unmapped management ACL/VRF,
//!   `ManualHardwareReview` Ring 2 directive, and non-empty Ring 3 residual)
//! - `RenderMode::AuditDropResidual` structured `TranslationReport`
//! - Closed-loop dataplane equivalence (`DifferentialReachabilityQuestion` == 0 drift)
//!   and `ManagementPostureQuestion` + `SiteSymmetryQuestion` verification.

use std::net::Ipv4Addr;

use hier_config_codecs::{
    InterfaceNamingPolicy, MigrationSpec, TranslationError, lower_tree, translate_device,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, Ipv4Prefix};
use hier_config_ir::RenderMode;
use hier_config_questions::{
    DifferentialReachabilityQuestion, HeaderConstraint, ManagementPostureQuestion,
    SiteSymmetryQuestion, UndefinedReferencesQuestion,
};
use hier_config_topology::NetworkSnapshot;

const IOS_SOURCE: &str = "\
hostname edge-01
ip domain-name corp.example
vrf definition MGMT
 description Out-of-band management
ip access-list extended EDGE_IN
 10 permit tcp 192.0.2.0 0.0.0.255 198.51.100.0 0.0.0.255 eq 443
 20 deny ip any any
ip access-list extended MGMT_VTY_IN
 10 permit tcp 192.0.2.0 0.0.0.255 any eq 22
 20 deny ip any any
interface Loopback0
 description Router-ID
 ip address 10.255.0.1 255.255.255.255
interface GigabitEthernet0/1
 description Core Uplink
 ip address 192.0.2.1 255.255.255.252
 ip access-group EDGE_IN in
 no shutdown
interface GigabitEthernet0/2
 description Server LAN
 ip address 198.51.100.1 255.255.255.0
 no shutdown
ip route 0.0.0.0 0.0.0.0 192.0.2.2
ntp source Loopback0
ntp server vrf MGMT 192.0.2.10 prefer
ip name-server vrf MGMT 192.0.2.53
aaa group server tacacs+ TAC_CORP
 ip vrf forwarding MGMT
 server 192.0.2.49 key SYNTHETIC_TAC_KEY
aaa authentication login default group TAC_CORP local
ip ssh version 2
line vty 0 4
 transport input ssh
 access-class MGMT_VTY_IN in vrf-also
 login authentication default
logging host vrf MGMT 192.0.2.514
snmp-server location DC1-Rack42
snmp-server contact noc@corp.example
snmp-server view ISO_VIEW iso included
snmp-server group NOC_V3 v3 priv read ISO_VIEW
snmp-server user mon_user NOC_V3 v3 auth sha SYNTHETIC_AUTH_1 priv aes128 SYNTHETIC_PRIV_1
";

#[test]
fn ios_to_eos_closed_loop_dataplane_and_management_equivalence() {
    let ios_tree = Tree::from_str(Platform::CiscoIos, IOS_SOURCE).expect("parse ios");
    let ios_device = lower_tree(&ios_tree).expect("lower ios");
    assert!(ios_device.residual.is_empty());

    let mut spec = MigrationSpec::new(Platform::AristaEos);
    spec.interface_map
        .insert("GigabitEthernet0/1".to_string(), "Ethernet1".to_string());
    spec.interface_map
        .insert("GigabitEthernet0/2".to_string(), "Ethernet2".to_string());

    let translated =
        translate_device(&ios_device, &spec, RenderMode::Strict).expect("strict IOS -> EOS");
    assert!(translated.report.manual_reviews.is_empty());
    assert!(translated.report.dropped_residual_lines.is_empty());

    // Re-lower the rendered EOS CLI from scratch to prove true closed-loop fidelity!
    let eos_relowered = lower_tree(&translated.rendered).expect("re-lower EOS");
    assert!(eos_relowered.residual.is_empty());

    // 1. Zero undefined references on translated EOS device.
    let snap_eos = NetworkSnapshot::new().with_device("edge-01", eos_relowered);
    let undef = UndefinedReferencesQuestion::new().execute(&snap_eos);
    assert_eq!(
        undef.rows().len(),
        0,
        "expected zero undefined references after IOS -> EOS translation, got: {:?}",
        undef.rows()
    );

    // 2. Closed-loop BDD DifferentialReachabilityQuestion: zero packet disposition drift!
    let snap_ios = NetworkSnapshot::new().with_device("edge-01", ios_device);
    let dp_ios = Dataplane::from_snapshot(&snap_ios);
    let dp_eos = Dataplane::from_snapshot(&snap_eos);
    let diff = DifferentialReachabilityQuestion::new()
        .with_headers(
            HeaderConstraint::ipv4()
                .with_src_ipv4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 10), 32).unwrap())
                .with_dst_ipv4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 10), 32).unwrap()),
        )
        .execute(&dp_ios, &dp_eos)
        .expect("differential reachability");
    assert_eq!(
        diff.rows().len(),
        0,
        "expected zero packet-disposition drift between IOS and translated EOS"
    );

    // 3. Management posture parity: zero failures on both source and translated device!
    let mp_q = ManagementPostureQuestion {
        nodes: vec![],
        failures_only: true,
    };
    assert_eq!(mp_q.evaluate(&snap_ios).rows().len(), 0);
    assert_eq!(mp_q.evaluate(&snap_eos).rows().len(), 0);
}

#[test]
fn strict_mode_fails_closed_on_unmapped_mgmt_acl_manual_ring2_and_residuals() {
    // Case A: Unmapped management ACL referenced by VTY access-class -> Strict fails closed.
    let unmapped_acl_ios = "\
hostname bad-acl-1
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
line vty 0 4
 transport input ssh
 access-class MISSING_ACL in
";
    let dev = lower_tree(&Tree::from_str(Platform::CiscoIos, unmapped_acl_ios).unwrap()).unwrap();
    let spec = MigrationSpec::new(Platform::AristaEos);
    let err = translate_device(&dev, &spec, RenderMode::Strict).unwrap_err();
    assert!(
        matches!(err, TranslationError::UnmappedManagementReference { ref name, .. } if name == "MISSING_ACL"),
        "expected UnmappedManagementReference, got: {err:?}"
    );
    // In AuditDropResidual mode, it records a High-severity manual_review item.
    let audited = translate_device(&dev, &spec, RenderMode::AuditDropResidual).unwrap();
    assert!(!audited.report.manual_reviews.is_empty());

    // Case B: Ring 2 ManualHardwareReview (TCAM profile) -> Strict fails closed, Audit reports.
    let tcam_ios = "\
hostname tcam-1
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
sdm prefer routing
system mtu jumbo 9216
service timestamps log datetime msec
";
    let dev_tcam = lower_tree(&Tree::from_str(Platform::CiscoIos, tcam_ios).unwrap()).unwrap();
    let err_tcam = translate_device(&dev_tcam, &spec, RenderMode::Strict).unwrap_err();
    assert!(
        matches!(
            err_tcam,
            TranslationError::ManualHardwareReviewRequired { count: 1, .. }
        ),
        "expected ManualHardwareReviewRequired, got: {err_tcam:?}"
    );
    let audited_tcam = translate_device(&dev_tcam, &spec, RenderMode::AuditDropResidual).unwrap();
    assert_eq!(audited_tcam.report.manual_reviews.len(), 1);
    assert_eq!(audited_tcam.report.mapped_equivalents.len(), 1);
    assert_eq!(audited_tcam.report.safe_drops.len(), 1);

    // Case C: Non-empty Ring 3 residual -> Strict fails closed, Audit records dropped lines.
    let residual_ios = "\
hostname res-1
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
lldp timer 30
";
    let dev_res = lower_tree(&Tree::from_str(Platform::CiscoIos, residual_ios).unwrap()).unwrap();
    let err_res = translate_device(&dev_res, &spec, RenderMode::Strict).unwrap_err();
    assert!(
        matches!(err_res, TranslationError::Render(_)),
        "expected Render(UnmodeledVendorResiduals), got: {err_res:?}"
    );
    let audited_res = translate_device(&dev_res, &spec, RenderMode::AuditDropResidual).unwrap();
    assert_eq!(
        audited_res.report.dropped_residual_lines,
        vec!["lldp timer 30".to_string()]
    );
}

#[test]
fn multi_vendor_translation_pairs_and_site_symmetry_management_snowflake() {
    let pairs: &[(Platform, Platform, &str)] = &[
        (
            Platform::CiscoXr,
            Platform::JuniperJunos,
            "\
hostname xr-to-junos
domain name corp.example
interface GigabitEthernet0/0/0/0
 ipv4 address 192.0.2.1 255.255.255.252
ntp server 192.0.2.10 prefer
logging host 192.0.2.514
",
        ),
        (
            Platform::CiscoNxos,
            Platform::NokiaSrl,
            "\
hostname nxos-to-srl
interface Ethernet1/1
 no switchport
 ip address 192.0.2.5/30
ntp server 192.0.2.10
logging host 192.0.2.514
",
        ),
        (
            Platform::HpProcurve,
            Platform::ArubaAoscx,
            "\
hostname \"procurve-to-aoscx\"
interface 1
 ip address 192.0.2.9 255.255.255.252
ntp server 192.0.2.10
logging host 192.0.2.514
",
        ),
        (
            Platform::FortinetFortios,
            Platform::Vyos,
            "\
config system global
  set hostname \"forti-to-vyos\"
config system interface
  edit \"wan1\"
    set ip 192.0.2.13 255.255.255.252
config system dns
  set domain \"corp.example\"
  set primary 192.0.2.53
config system ntp
  set ntpsync enable
  config ntpserver
    edit 1
      set server \"192.0.2.10\"
",
        ),
    ];

    for &(src, dst, raw) in pairs {
        let src_dev = lower_tree(&Tree::from_str(src, raw).expect("parse src")).expect("lower src");
        let mut spec = MigrationSpec::new(dst);
        spec.naming_policy = InterfaceNamingPolicy::CanonicalSequential;
        let out = translate_device(&src_dev, &spec, RenderMode::Strict)
            .unwrap_or_else(|e| panic!("translation {src:?} -> {dst:?} failed: {e}"));
        let re = lower_tree(&out.rendered).expect("re-lower translated");
        assert!(
            !re.neutral.interfaces.is_empty(),
            "expected translated interfaces on {dst:?}"
        );
        let snap = NetworkSnapshot::new().with_device("dev", re);
        assert_eq!(
            UndefinedReferencesQuestion::new()
                .execute(&snap)
                .rows()
                .len(),
            0,
            "undefined references after {src:?} -> {dst:?}"
        );
    }

    // Verify SiteSymmetryQuestion flags a site missing NTP/SNMPv3 as a snowflake.
    let canonical_site = "\
hostname site-r1
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
ntp server 192.0.2.10
snmp-server group NOC_V3 v3 priv read ISO_VIEW
";
    let drifted_site = "\
hostname site-r1
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
";
    let mut snap = NetworkSnapshot::new();
    for site in ["sitea-r1", "siteb-r1"] {
        let dev = lower_tree(&Tree::from_str(Platform::CiscoIos, canonical_site).unwrap()).unwrap();
        snap = snap.with_device(site, dev);
    }
    let drift_dev = lower_tree(&Tree::from_str(Platform::CiscoIos, drifted_site).unwrap()).unwrap();
    snap = snap.with_device("sitec-r1", drift_dev);
    let report = SiteSymmetryQuestion::new().execute(&snap);
    assert_eq!(report.snowflakes.len(), 1);
    assert!(
        report.snowflakes[0]
            .missing_features
            .iter()
            .any(|f| f.contains("mgmt.ntp.configured")),
        "expected mgmt.ntp.configured in missing_features, got: {:?}",
        report.snowflakes[0].missing_features
    );
}
