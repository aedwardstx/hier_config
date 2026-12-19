//! Round-trip codec tests for EIGRP, RIP, and interface bandwidth/delay across
//! Cisco IOS, Cisco NX-OS, and Arista EOS.
//!
//! All IPv4 addresses strictly use RFC 5737 documentation ranges.

use crate::common::{assert_contains_all, lower_raw, render_config, tree_text};
use std::net::Ipv4Addr;

use hier_config_codecs::lower_tree;
use hier_config_core::Platform;
use hier_config_ir::{EigrpKValues, RenderMode};

fn round_trip(platform: Platform, raw: &str) -> (hier_config_ir::NeutralDeviceConfig, String) {
    let lowered = lower_raw(platform, raw);
    let rendered = render_config(&lowered, platform, RenderMode::Strict);
    let re_lowered = lower_tree(&rendered.tree).expect("re-lower rendered config");
    assert_eq!(
        lowered.neutral, re_lowered.neutral,
        "IR model mismatch for {platform:?}"
    );
    (lowered, tree_text(&rendered.tree))
}

#[test]
fn cisco_ios_eigrp_and_residual_round_trip() {
    let cfg = "\
hostname r1
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
 bandwidth 100000
 delay 50
!
interface Loopback0
 ip address 203.0.113.1 255.255.255.255
!
router eigrp 100
 eigrp router-id 203.0.113.1
 metric weights 0 1 0 2 0 0
 network 192.0.2.0 0.0.0.255
 network 203.0.113.1 0.0.0.0
 passive-interface Loopback0
 redistribute connected
 redistribute static
 distance eigrp 85 165
 no auto-summary
";

    let (lowered, rendered_text) = round_trip(Platform::CiscoIos, cfg);

    let gi = &lowered.neutral.interfaces["GigabitEthernet0/1"];
    let eigrp_if = gi.eigrp().expect("eigrp interface config");
    assert_eq!(eigrp_if.bandwidth_kbps, Some(100_000));
    assert_eq!(eigrp_if.delay_tens_usec, Some(50));

    assert_eq!(lowered.neutral.routing.eigrp_processes.len(), 1);
    let eigrp = &lowered.neutral.routing.eigrp_processes[0];
    assert_eq!(eigrp.asn, 100);
    assert_eq!(eigrp.router_id, Some(Ipv4Addr::new(203, 0, 113, 1)));
    assert_eq!(eigrp.k_values, EigrpKValues::new(1, 0, 2, 0, 0));
    assert_eq!(eigrp.networks.len(), 2);
    assert!(eigrp.passive_interfaces.contains("Loopback0"));
    assert!(eigrp.redistribute_connected && eigrp.redistribute_static);
    assert_eq!((eigrp.internal_ad, eigrp.external_ad), (85, 165));

    assert_contains_all(
        &rendered_text,
        &[
            "no auto-summary",
            "bandwidth 100000",
            "delay 50",
            "metric weights 0 1 0 2 0 0",
        ],
    );
}

#[test]
fn cisco_ios_rip_and_residual_round_trip() {
    let cfg = "\
hostname r1
interface Loopback0
 ip address 198.51.100.1 255.255.255.255
!
router rip
 version 2
 network 198.51.100.0
 passive-interface Loopback0
 redistribute static
 distance 125
 no auto-summary
";

    let (lowered, rendered_text) = round_trip(Platform::CiscoIos, cfg);

    assert_eq!(lowered.neutral.routing.rip_processes.len(), 1);
    let rip = &lowered.neutral.routing.rip_processes[0];
    assert_eq!(rip.version, 2);
    assert_eq!(rip.networks.len(), 1);
    assert!(rip.passive_interfaces.contains("Loopback0"));
    assert!(rip.redistribute_static);
    assert_eq!(rip.admin_distance, 125);
    assert!(rendered_text.contains("no auto-summary"));
    assert!(rendered_text.contains("router rip"));
}

#[test]
fn cisco_nxos_eigrp_and_rip_round_trip() {
    let cfg = "\
hostname nx1
interface Ethernet1/1
 no switchport
 ip address 192.0.2.1/30
 bandwidth 1000000
 delay 10
 ip router eigrp 200
 ip passive-interface eigrp 200
router eigrp 200
 router-id 203.0.113.2
 network 192.0.2.0/24
 passive-interface default
 no passive-interface Ethernet1/1
 redistribute connected
router rip
 version 2
 network 198.51.100.0/24
 redistribute connected
";

    let (lowered, rendered_text) = round_trip(Platform::CiscoNxos, cfg);
    let eth = &lowered.neutral.interfaces["Ethernet1/1"];
    let eigrp_if = eth.eigrp().expect("eigrp if");
    assert_eq!(eigrp_if.asn, Some(200));
    assert!(eigrp_if.passive);
    assert_eq!(eigrp_if.bandwidth_kbps, Some(1_000_000));
    assert_eq!(eigrp_if.delay_tens_usec, Some(10));

    assert_eq!(lowered.neutral.routing.eigrp_processes.len(), 1);
    assert!(lowered.neutral.routing.eigrp_processes[0].passive_interface_default);
    assert!(
        lowered.neutral.routing.eigrp_processes[0]
            .active_interfaces
            .contains("Ethernet1/1")
    );
    assert_eq!(lowered.neutral.routing.rip_processes.len(), 1);
    assert_contains_all(
        &rendered_text,
        &["router eigrp 200", "ip router eigrp 200", "router rip"],
    );
}

#[test]
fn arista_eos_eigrp_vrf_and_rip_round_trip() {
    let cfg = "\
hostname eos1
vrf instance PROD
interface Ethernet1
 no switchport
 ip address 192.0.2.1/30
 bandwidth 500000
 delay 20
router eigrp 300
 address-family ipv4 vrf PROD
  eigrp router-id 203.0.113.3
  network 192.0.2.0 0.0.0.255
  redistribute static
router rip vrf PROD
 version 2
 network 198.51.100.0/25
 passive-interface default
 no passive-interface Ethernet1
";

    let (lowered, rendered_text) = round_trip(Platform::AristaEos, cfg);
    assert_eq!(lowered.neutral.routing.eigrp_processes.len(), 1);
    assert_eq!(lowered.neutral.routing.eigrp_processes[0].vrf, "PROD");
    assert_eq!(lowered.neutral.routing.eigrp_processes[0].asn, 300);

    assert_eq!(lowered.neutral.routing.rip_processes.len(), 1);
    assert_eq!(lowered.neutral.routing.rip_processes[0].vrf, "PROD");
    assert_eq!(
        lowered.neutral.routing.rip_processes[0].networks[0].prefix_len(),
        25
    );

    assert_contains_all(
        &rendered_text,
        &[
            "address-family ipv4 vrf PROD",
            "router rip vrf PROD",
            "network 198.51.100.0/25",
        ],
    );
}
