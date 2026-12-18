//! Unit and lossless round-trip tests for IS-IS IR modeling and Tier-1
//! vendor codecs (`CISCO_IOS`, `ARISTA_EOS`, `JUNIPER_JUNOS`).

use hier_config_codecs::{codec_for_platform, lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    DEFAULT_ISIS_METRIC, IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisNetworkType,
    IsisProcess, REDACTION_PLACEHOLDER, RenderMode,
};

fn assert_lossless_roundtrip(platform: Platform, raw: &str) -> hier_config_ir::NeutralDeviceConfig {
    let source = Tree::from_str(platform, raw).expect("parse source");
    let codec = codec_for_platform(platform).expect("codec registered");
    let canonical = codec.canonicalize_tree(&source).expect("canonicalize");
    let lowered = lower_tree(&source).expect("lower");
    let rendered = render_tree(&lowered, platform, RenderMode::Strict).expect("render");
    let diff = canonical
        .config_to_get_to(&rendered.tree)
        .expect("remediation diff");
    let diff_lines = diff.lines(diff.root, false);
    assert!(
        diff_lines.is_empty(),
        "expected empty remediation diff on {platform:?}, got:\n{}",
        diff_lines.join("\n")
    );
    lowered
}

#[test]
fn isis_net_address_parsing() {
    let net = IsisNetAddress::parse("49.0001.1921.6800.1001.00").expect("valid 10-byte NET");
    assert_eq!(net.area_id, "49.0001");
    assert_eq!(net.system_id, "1921.6800.1001");
    assert_eq!(net.nsel, "00");
    assert_eq!(net.to_string(), "49.0001.1921.6800.1001.00");

    // 8-byte NET (1-byte area ID) and uppercase normalization
    let short_net = IsisNetAddress::parse("49.ABCD.EF01.2345.00").expect("valid 8-byte NET");
    assert_eq!(short_net.area_id, "49");
    assert_eq!(short_net.system_id, "abcd.ef01.2345");
    assert_eq!(short_net.nsel, "00");

    // Longer area ID (5 bytes)
    let long_net =
        IsisNetAddress::parse("49.0001.0002.1921.6800.1001.00").expect("valid 12-byte NET");
    assert_eq!(long_net.area_id, "49.0001.0002");
    assert_eq!(long_net.system_id, "1921.6800.1001");

    // Invalid NETs rejected
    assert!(IsisNetAddress::parse("").is_none());
    assert!(IsisNetAddress::parse("49.0001").is_none());
    assert!(IsisNetAddress::parse("49.0001.1921.6800.1001.000").is_none());
    assert!(IsisNetAddress::parse("49.0001.ZZZZ.6800.1001.00").is_none());
}

#[test]
fn isis_level_network_type_and_process_helpers() {
    assert_eq!(
        IsisLevel::Level1.intersect(IsisLevel::Level1_2),
        Some(IsisLevel::Level1)
    );
    assert_eq!(
        IsisLevel::Level2.intersect(IsisLevel::Level1_2),
        Some(IsisLevel::Level2)
    );
    assert_eq!(IsisLevel::Level1.intersect(IsisLevel::Level2), None);
    assert_eq!(IsisLevel::Level1.as_str(), "level_1");
    assert_eq!(IsisLevel::Level2.as_str(), "level_2");
    assert_eq!(IsisLevel::Level1_2.as_str(), "level_1_2");
    assert_eq!(IsisNetworkType::Broadcast.as_str(), "broadcast");
    assert_eq!(IsisNetworkType::PointToPoint.as_str(), "point_to_point");
    assert_eq!(DEFAULT_ISIS_METRIC, 10);

    let mut proc = IsisProcess::new("CORE");
    proc.passive_interface_default = true;
    proc.active_interfaces.insert("Ethernet1".to_string());
    assert!(proc.is_interface_passive("Loopback0", None));
    assert!(!proc.is_interface_passive("Ethernet1", None));

    let mut cfg = IsisInterfaceConfig::new(Some("CORE".to_string()));
    cfg.metric_l1 = Some(15);
    cfg.metric_l2 = Some(25);
    assert_eq!(cfg.metric_for_level(IsisLevel::Level1), Some(15));
    assert_eq!(cfg.metric_for_level(IsisLevel::Level2), Some(25));
    assert_eq!(cfg.metric_for_level(IsisLevel::Level1_2), Some(15));
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn cisco_ios_isis_lossless_roundtrip_and_secret_redaction() {
    let raw = "\
hostname r-ios-isis
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip router isis CORE
 isis passive
interface GigabitEthernet0/1
 ip address 198.51.100.1 255.255.255.252
 ip router isis CORE
 isis circuit-type level-1
 isis metric 20
 isis network point-to-point
 isis password SuperSecretIsisKey
interface GigabitEthernet0/2
 ip address 198.51.100.5 255.255.255.252
 ip router isis CORE
 isis metric 15 level-1
 isis metric 30 level-2
router isis CORE
 net 49.0001.1921.6800.1001.00
 is-type level-1-2
 passive-interface Loopback0
 redistribute connected
 redistribute static
";

    let lowered = assert_lossless_roundtrip(Platform::CiscoIos, raw);
    assert_eq!(lowered.neutral.routing.isis_processes.len(), 1);
    let isis = &lowered.neutral.routing.isis_processes[0];
    assert_eq!(isis.tag, "CORE");
    assert_eq!(isis.area_id(), Some("49.0001"));
    assert_eq!(isis.system_id(), Some("1921.6800.1001"));
    assert_eq!(isis.level, IsisLevel::Level1_2);
    assert!(isis.passive_interfaces.contains("Loopback0"));
    assert!(isis.redistribute_connected);
    assert!(isis.redistribute_static);

    let gi1 = lowered
        .neutral
        .interfaces
        .get("GigabitEthernet0/1")
        .expect("Gi0/1")
        .isis()
        .expect("Gi0/1 isis");
    assert_eq!(gi1.process_tag.as_deref(), Some("CORE"));
    assert_eq!(gi1.level, Some(IsisLevel::Level1));
    assert_eq!(gi1.metric_l1, Some(20));
    assert_eq!(gi1.metric_l2, Some(20));
    assert_eq!(gi1.network_type, Some(IsisNetworkType::PointToPoint));
    assert_eq!(
        gi1.authentication_key
            .as_ref()
            .map(hier_config_ir::SecretValue::reveal),
        Some("SuperSecretIsisKey")
    );

    let gi2 = lowered
        .neutral
        .interfaces
        .get("GigabitEthernet0/2")
        .expect("Gi0/2")
        .isis()
        .expect("Gi0/2 isis");
    assert_eq!(gi2.metric_l1, Some(15));
    assert_eq!(gi2.metric_l2, Some(30));

    // SecretValue redaction by default in JSON
    let redacted = lowered.to_json(false).expect("redacted json");
    assert!(!redacted.contains("SuperSecretIsisKey"));
    assert!(redacted.contains(REDACTION_PLACEHOLDER));

    let revealed = lowered.to_json(true).expect("revealed json");
    assert!(revealed.contains("SuperSecretIsisKey"));
}

#[test]
fn arista_eos_isis_lossless_roundtrip_and_secret_redaction() {
    let raw = "\
hostname r-eos-isis
interface Loopback0
 ip address 192.0.2.2/32
 isis enable UNDERLAY
 isis passive
interface Ethernet1
 no switchport
 ip address 198.51.100.2/30
 isis enable UNDERLAY
 isis circuit-type level-2
 isis metric 25
 isis network point-to-point
 isis authentication key EosIsisSecret99
router isis UNDERLAY
 net 49.0002.1921.6800.1002.00
 is-type level-2
 passive-interface Loopback0
 redistribute static
";

    let lowered = assert_lossless_roundtrip(Platform::AristaEos, raw);
    assert_eq!(lowered.neutral.routing.isis_processes.len(), 1);
    let isis = &lowered.neutral.routing.isis_processes[0];
    assert_eq!(isis.tag, "UNDERLAY");
    assert_eq!(isis.area_id(), Some("49.0002"));
    assert_eq!(isis.system_id(), Some("1921.6800.1002"));
    assert_eq!(isis.level, IsisLevel::Level2);
    assert!(isis.redistribute_static);

    let eth1 = lowered
        .neutral
        .interfaces
        .get("Ethernet1")
        .expect("Ethernet1")
        .isis()
        .expect("Ethernet1 isis");
    assert_eq!(eth1.process_tag.as_deref(), Some("UNDERLAY"));
    assert_eq!(eth1.level, Some(IsisLevel::Level2));
    assert_eq!(eth1.metric_l1, Some(25));
    assert_eq!(eth1.metric_l2, Some(25));
    assert_eq!(eth1.network_type, Some(IsisNetworkType::PointToPoint));

    let redacted = lowered.to_json(false).expect("redacted json");
    assert!(!redacted.contains("EosIsisSecret99"));
    assert!(redacted.contains(REDACTION_PLACEHOLDER));
    assert!(
        lowered
            .to_json(true)
            .expect("revealed")
            .contains("EosIsisSecret99")
    );
}

#[test]
fn juniper_junos_isis_lossless_roundtrip_and_secret_redaction() {
    let raw = "\
set system host-name r-junos-isis
set interfaces lo0 unit 0 family inet address 192.0.2.3/32
set interfaces lo0 unit 0 family iso address 49.0002.1921.6800.1003.00
set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.6/30
set interfaces ge-0/0/0 unit 0 family iso
set protocols isis level 1 disable
set protocols isis interface lo0.0 passive
set protocols isis interface ge-0/0/0.0 point-to-point
set protocols isis interface ge-0/0/0.0 level 2 metric 40
set protocols isis interface ge-0/0/0.0 hello-authentication-key JunosIsisSecret77
";

    let lowered = assert_lossless_roundtrip(Platform::JuniperJunos, raw);
    assert_eq!(lowered.neutral.routing.isis_processes.len(), 1);
    let isis = &lowered.neutral.routing.isis_processes[0];
    assert_eq!(isis.area_id(), Some("49.0002"));
    assert_eq!(isis.system_id(), Some("1921.6800.1003"));
    assert_eq!(isis.level, IsisLevel::Level2);

    let lo0 = lowered
        .neutral
        .interfaces
        .get("lo0.0")
        .expect("lo0.0")
        .isis()
        .expect("lo0.0 isis");
    assert!(lo0.passive);

    let ge0 = lowered
        .neutral
        .interfaces
        .get("ge-0/0/0.0")
        .expect("ge-0/0/0.0")
        .isis()
        .expect("ge-0/0/0.0 isis");
    assert_eq!(ge0.network_type, Some(IsisNetworkType::PointToPoint));
    assert_eq!(ge0.metric_l2, Some(40));

    let redacted = lowered.to_json(false).expect("redacted json");
    assert!(!redacted.contains("JunosIsisSecret77"));
    assert!(redacted.contains(REDACTION_PLACEHOLDER));
    assert!(
        lowered
            .to_json(true)
            .expect("revealed")
            .contains("JunosIsisSecret77")
    );
}

#[test]
fn isis_codecs_cover_vrf_defaults_broadcast_and_level_variants() {
    // IOS unnamed process + VRF + passive-interface default + no passive + broadcast + level-2-only
    let ios_raw = "\
hostname r-ios-vrf
vrf definition BLUE
 rd 65001:20
interface GigabitEthernet0/1
 vrf forwarding BLUE
 ip address 198.51.100.9 255.255.255.252
 ip router isis
 isis circuit-type level-2-only
 isis network broadcast
router isis
 vrf BLUE
 net 49.0001.0000.0000.0010.00
 is-type level-2-only
 passive-interface default
 no passive-interface GigabitEthernet0/1
";
    let ios = assert_lossless_roundtrip(Platform::CiscoIos, ios_raw);
    assert_eq!(ios.neutral.routing.isis_processes[0].vrf, "BLUE");
    assert!(ios.neutral.routing.isis_processes[0].passive_interface_default);
    assert!(
        ios.neutral.routing.isis_processes[0]
            .active_interfaces
            .contains("GigabitEthernet0/1")
    );

    // EOS VRF + address-family ipv4 unicast + per-level metrics + broadcast + key 7
    let eos_raw = "\
hostname r-eos-vrf
vrf instance GREEN
interface Ethernet1
 no switchport
 vrf GREEN
 ip address 198.51.100.13/30
 isis enable CORE
 isis metric 12 level-1
 isis metric 24 level-2
 isis network broadcast
 isis authentication key 7 EncKey123
ip routing vrf GREEN
router isis CORE vrf GREEN
 net 49.0001.0000.0000.0020.00
 is-type level-1
 passive-interface default
 no passive-interface Ethernet1
 address-family ipv4 unicast
  redistribute connected
";
    let eos_tree = Tree::from_str(Platform::AristaEos, eos_raw).expect("parse eos");
    let eos = lower_tree(&eos_tree).expect("lower eos");
    assert_eq!(eos.neutral.routing.isis_processes[0].vrf, "GREEN");
    assert_eq!(
        eos.neutral.routing.isis_processes[0].level,
        IsisLevel::Level1
    );
    assert!(eos.neutral.routing.isis_processes[0].redistribute_connected);
    let rendered_eos =
        render_tree(&eos, Platform::AristaEos, RenderMode::Strict).expect("render eos");
    let relowered_eos = lower_tree(&rendered_eos.tree).expect("relower eos");
    assert_eq!(eos.neutral, relowered_eos.neutral);

    // Junos level 2 disable (L1-only) + per-interface level disable + bare interface
    let junos_raw = "\
set system host-name r-junos-l1
set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0030.00
set interfaces ge-0/0/0 unit 0 family iso
set interfaces ge-0/0/1 unit 0 family iso
set interfaces ge-0/0/2 unit 0 family iso
set protocols isis level 2 disable
set protocols isis interface ge-0/0/0.0 level 2 disable
set protocols isis interface ge-0/0/1.0 level 1 disable
set protocols isis interface ge-0/0/2.0
";
    let junos = assert_lossless_roundtrip(Platform::JuniperJunos, junos_raw);
    assert_eq!(
        junos.neutral.routing.isis_processes[0].level,
        IsisLevel::Level1
    );
    assert_eq!(
        junos.neutral.interfaces["ge-0/0/0.0"]
            .isis()
            .expect("ge0")
            .level,
        Some(IsisLevel::Level1)
    );
    assert_eq!(
        junos.neutral.interfaces["ge-0/0/1.0"]
            .isis()
            .expect("ge1")
            .level,
        Some(IsisLevel::Level2)
    );
}
