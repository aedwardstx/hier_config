//! Rust Showcase 1: IR Builder, Serde Redaction & In-Place Mutable Workflow.
//!
//! Demonstrates pure-Rust ergonomics over `hier_config_ir` and `hier_config_codecs`:
//! 1. Build a realistic multi-feature `NeutralConfig` from scratch in Rust
//!    (VRF, L2/L3 interfaces, OSPF + eBGP, prefix-list, route-policy, IPv4 ACL,
//!    and `ManagementConfig` with `SecretValue`-redacted credentials).
//! 2. Round-trip through `serde_json`, proving secrets are scrubbed to `<REDACTED>`
//!    by default and preserved only when explicitly revealed.
//! 3. Load an existing Cisco IOS configuration (with unmodeled vendor residuals)
//!    into a 3-Ring `DeviceConfig` via `device_from_text()`.
//! 4. Mutate the `DeviceConfig` in place using `_mut()` domain helpers across
//!    interfaces, BGP, ACLs, and management.
//! 5. Render back losslessly with `RenderMode::Strict` via `render_tree()`,
//!    confirming Ring 3 residuals survive untouched alongside the new IR edits.
//!
//! Run with:
//! ```bash
//! cargo run --locked -p hier_config_codecs --example ir_builder_and_mutate
//! ```

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{device_from_text, render_tree};
use hier_config_core::Platform;
use hier_config_ir::{
    AaaGroupMember, AaaGroupProtocol, AaaServerGroup, AclAction, AclLine, BgpNeighbor, BgpProcess,
    DeviceConfig, InterfaceConfig, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, LocalUser,
    LoweringOptions, NeutralConfig, NeutralVlan, NeutralVrf, NtpServerEntry, OspfNetwork,
    OspfProcess, PortRange, PrefixList, PrefixListEntry, RenderMode, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, SecretValue, SnmpCommunity, SshServiceConfig,
    SwitchportMode, SyslogTarget,
};

const BROWNFIELD_IOS: &str = "\
hostname dc1-leaf-01
!
service timestamps debug datetime msec
service timestamps log datetime msec
archive
 path bootflash:cfg-backup
!
ip domain-name corp.example.net
ntp server 192.0.2.123
logging host 192.0.2.51
!
ip access-list extended EDGE_IN
 10 deny tcp any any eq 23
 20 permit tcp any any eq 443
 30 permit ip any any
!
interface Loopback0
 description Router-ID
 ip address 10.255.0.1 255.255.255.255
!
interface GigabitEthernet0/0
 description Uplink to spine-01
 ip address 10.0.12.1 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/1
 description Access segment
 ip address 192.0.2.1 255.255.255.0
 ip access-group EDGE_IN in
 no shutdown
!
router bgp 65001
 bgp router-id 10.255.0.1
 neighbor 10.0.12.2 remote-as 65000
!
end
";

fn populate_management(cfg: &mut NeutralConfig) {
    let mgmt = cfg.management_mut();
    mgmt.identity.domain_name = Some("corp.example.net".to_string());
    mgmt.identity.timezone = Some("UTC".to_string());
    mgmt.time_and_naming.ntp_servers.push(NtpServerEntry {
        address: "192.0.2.123".to_string(),
        vrf: None,
        source_iface: None,
        prefer: true,
        key_id: Some(1),
    });
    mgmt.time_and_naming
        .ntp_keys
        .insert(1, SecretValue::new("ntp-auth-secret-1"));
    mgmt.aaa.server_groups.insert(
        "TAC_CORP".to_string(),
        AaaServerGroup {
            name: "TAC_CORP".to_string(),
            protocol: AaaGroupProtocol::TacacsPlus,
            vrf: None,
            source_iface: None,
            servers: vec![AaaGroupMember {
                host: "192.0.2.49".to_string(),
                key: Some(SecretValue::new("tacacs-secret-42")),
                ..AaaGroupMember::default()
            }],
        },
    );
    mgmt.aaa.local_users.insert(
        "netops".to_string(),
        LocalUser {
            username: "netops".to_string(),
            privilege: Some(15),
            secret: Some(SecretValue::new("local-admin-hash-xyz")),
            ..LocalUser::default()
        },
    );
    mgmt.access.ssh = Some(SshServiceConfig {
        version: Some(2),
        ..SshServiceConfig::default()
    });
    mgmt.observability.syslog_hosts.push(SyslogTarget {
        host: "192.0.2.51".to_string(),
        vrf: None,
        transport: None,
        port: None,
        facility: None,
        min_severity: None,
        source_iface: None,
    });
    mgmt.observability.snmp.communities.push(SnmpCommunity {
        community: SecretValue::new("corp-snmp-ro-secret"),
        access_mode: "ro".to_string(),
        client_filter: None,
    });
}

fn build_greenfield_leaf() -> Result<NeutralConfig, Box<dyn std::error::Error>> {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some("dc2-leaf-01".to_string());

    // VRF
    cfg.vrfs.insert(
        "CORP".to_string(),
        NeutralVrf {
            name: "CORP".to_string(),
            description: Some("Corporate tenant".to_string()),
            route_distinguisher: Some("65002:100".to_string()),
            import_route_targets: BTreeSet::from(["65002:100".to_string()]),
            export_route_targets: BTreeSet::from(["65002:100".to_string()]),
            ..NeutralVrf::default()
        },
    );

    // Switching VLANs
    let mut vlan10 = NeutralVlan::new(10);
    vlan10.name = Some("CORP_USERS".to_string());
    cfg.switching_mut().vlans.insert(10, vlan10);

    // L3 Loopback0
    let mut lo0 = InterfaceConfig::new("Loopback0");
    lo0.description = Some("Underlay Router-ID".into());
    lo0.l3_mut()
        .ipv4_addresses
        .push("10.255.2.1/32".parse::<Ipv4Prefix>()?);
    cfg.interfaces.insert("Loopback0".to_string(), lo0);

    // L3 Uplink with ingress ACL
    let mut eth1 = InterfaceConfig::new("Ethernet1");
    eth1.description = Some("Uplink to spine-01".into());
    eth1.mtu = Some(9214);
    eth1.l3_mut()
        .ipv4_addresses
        .push("10.0.22.1/30".parse::<Ipv4Prefix>()?);
    eth1.security_mut().ingress_ipv4_acl = Some("EDGE_IN".to_string());
    cfg.interfaces.insert("Ethernet1".to_string(), eth1);

    // L2 Access port
    let mut eth2 = InterfaceConfig::new("Ethernet2");
    eth2.description = Some("Workstation port".into());
    let l2 = eth2.l2_mut();
    l2.mode = Some(SwitchportMode::Access);
    l2.access_vlan = Some(10);
    cfg.interfaces.insert("Ethernet2".to_string(), eth2);

    // OSPF + BGP
    let mut ospf = OspfProcess::new("1");
    ospf.router_id = Some(Ipv4Addr::new(10, 255, 2, 1));
    ospf.networks = vec![
        OspfNetwork {
            prefix: "10.0.22.0/30".parse::<Ipv4Prefix>()?,
            area: 0,
        },
        OspfNetwork {
            prefix: "10.255.2.1/32".parse::<Ipv4Prefix>()?,
            area: 0,
        },
    ];
    cfg.routing_mut().ospf_processes.push(ospf);

    let mut bgp = BgpProcess::new(65002);
    bgp.router_id = Some(Ipv4Addr::new(10, 255, 2, 1));
    bgp.networks = vec!["10.255.2.1/32".parse::<IpPrefix>()?];
    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 22, 2));
    let mut neighbor = BgpNeighbor::new(peer_ip);
    neighbor.remote_as = Some(65000);
    neighbor.description = Some("spine-01".to_string());
    neighbor.export_policy = Some("RM_TO_SPINE".to_string());
    neighbor.password = Some(SecretValue::new("bgp-md5-secret-key"));
    bgp.neighbors.insert(peer_ip, neighbor);
    cfg.routing_mut().bgp_processes.push(bgp);

    // Policy: prefix-list + route-policy
    let policy = cfg.policy_mut();
    policy.prefix_lists.insert(
        "PL_LOOPBACKS".to_string(),
        PrefixList {
            name: "PL_LOOPBACKS".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: "10.255.0.0/16".parse::<IpPrefix>()?,
                min_prefix_len: Some(32),
                max_prefix_len: Some(32),
            }],
        },
    );
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = Some(10);
    stmt.match_prefix_lists = vec!["PL_LOOPBACKS".to_string()];
    stmt.set_local_preference = Some(200);
    policy.route_policies.insert(
        "RM_TO_SPINE".to_string(),
        RoutePolicy {
            name: "RM_TO_SPINE".to_string(),
            statements: vec![stmt],
        },
    );

    // Security: IPv4 ACL
    let mut deny_telnet = AclLine::new(AclAction::Deny);
    deny_telnet.sequence = Some(10);
    deny_telnet.protocol = IpProtocol::Tcp;
    deny_telnet.dst_ports = vec![PortRange::single(23)];

    let mut permit_all = AclLine::new(AclAction::Permit);
    permit_all.sequence = Some(20);

    cfg.security_mut().ipv4_acls.insert(
        "EDGE_IN".to_string(),
        IpAccessList {
            name: "EDGE_IN".to_string(),
            lines: vec![deny_telnet, permit_all],
        },
    );

    populate_management(&mut cfg);
    Ok(cfg)
}

fn ensure(cond: bool, msg: &str) -> Result<(), Box<dyn std::error::Error>> {
    if cond { Ok(()) } else { Err(msg.into()) }
}

fn mutate_brownfield_device(device: &mut DeviceConfig) -> Result<(), Box<dyn std::error::Error>> {
    // 3a. Mutate interface MTU & description
    if let Some(gi0) = device.neutral.interfaces.get_mut("GigabitEthernet0/0") {
        gi0.description = Some("Uplink to spine-01 (jumbo)".into());
        gi0.mtu = Some(9000);
    }
    // 3b. Add a new Loopback1 interface
    let mut lo1 = InterfaceConfig::new("Loopback1");
    lo1.description = Some("Telemetry Anycast VIP".into());
    lo1.l3_mut()
        .ipv4_addresses
        .push("10.255.99.1/32".parse::<Ipv4Prefix>()?);
    device
        .neutral
        .interfaces
        .insert("Loopback1".to_string(), lo1);

    // 3c. Mutate BGP process to add a second spine neighbor
    if let Some(bgp) = device.neutral.routing_mut().bgp_processes.first_mut() {
        let spine2 = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 6));
        let mut peer2 = BgpNeighbor::new(spine2);
        peer2.remote_as = Some(65000);
        peer2.description = Some("spine-02".to_string());
        bgp.neighbors.insert(spine2, peer2);
    }

    // 3d. Mutate IPv4 ACL via security_mut()
    if let Some(acl) = device.neutral.security_mut().ipv4_acls.get_mut("EDGE_IN") {
        let mut permit_ssh = AclLine::new(AclAction::Permit);
        permit_ssh.sequence = Some(15);
        permit_ssh.protocol = IpProtocol::Tcp;
        permit_ssh.src_prefix = Some("192.0.2.0/24".parse::<Ipv4Prefix>()?);
        permit_ssh.dst_ports = vec![PortRange::single(22)];
        std::sync::Arc::make_mut(acl).lines.insert(1, permit_ssh);
    }

    // 3e. Mutate ManagementConfig via management_mut()
    device
        .neutral
        .management_mut()
        .time_and_naming
        .ntp_servers
        .push(NtpServerEntry {
            address: "192.0.2.124".to_string(),
            vrf: None,
            source_iface: None,
            prefer: false,
            key_id: None,
        });
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== 1. Build Greenfield NeutralConfig & Verify SecretValue Serde ===");
    let greenfield = build_greenfield_leaf()?;
    let redacted_json = greenfield.to_json(false)?;
    let revealed_json = greenfield.to_json(true)?;

    ensure(
        !redacted_json.contains("bgp-md5-secret-key"),
        "BGP secret leaked into redacted JSON",
    )?;
    ensure(
        !redacted_json.contains("tacacs-secret-42"),
        "TACACS secret leaked into redacted JSON",
    )?;
    ensure(
        redacted_json.contains("<REDACTED>"),
        "expected <REDACTED> placeholders in default JSON",
    )?;
    ensure(
        revealed_json.contains("bgp-md5-secret-key"),
        "expected BGP secret in revealed JSON",
    )?;

    let roundtripped: NeutralConfig = serde_json::from_str(&revealed_json)?;
    ensure(greenfield == roundtripped, "JSON round-trip mismatch")?;
    println!(
        "  [PASS] Built {} ({} interfaces, {} redacted secrets, JSON round-trip exact)",
        greenfield.hostname().unwrap_or("unknown"),
        greenfield.interfaces.len(),
        redacted_json.matches("<REDACTED>").count(),
    );

    println!("\n=== 2. Load Brownfield Cisco IOS into DeviceConfig (Retaining Residuals) ===");
    let mut device: DeviceConfig =
        device_from_text("cisco_ios", BROWNFIELD_IOS, LoweringOptions::default())?;
    ensure(
        !device.residual.is_empty(),
        "expected retained Ring 3 residuals",
    )?;
    println!(
        "  [PASS] Loaded {} with {} interfaces and {} residual line(s)",
        device.neutral.hostname().unwrap_or("unknown"),
        device.neutral.interfaces.len(),
        device
            .residual
            .tree
            .lines(device.residual.tree.root, false)
            .len(),
    );

    println!("\n=== 3. Mutate DeviceConfig In Place via _mut() Domain Helpers ===");
    mutate_brownfield_device(&mut device)?;
    println!("  [PASS] Mutated interfaces, BGP, EDGE_IN ACL, and NTP in place");

    println!("\n=== 4. Strict Lossless Render Back to Cisco IOS ===");
    let rendered = render_tree(&device, Platform::CiscoIos, RenderMode::Strict)?;
    let lines = rendered.tree.lines(rendered.tree.root, false);
    ensure(
        lines
            .iter()
            .any(|l| l.contains("path bootflash:cfg-backup")),
        "missing preserved archive residual",
    )?;
    ensure(
        lines.iter().any(|l| l == "interface Loopback1"),
        "missing Loopback1",
    )?;
    ensure(
        lines.iter().any(|l| l.contains("10.0.12.6")),
        "missing spine-02 BGP neighbor",
    )?;
    ensure(
        lines.iter().any(|l| l == "ntp server 192.0.2.124"),
        "missing backup NTP server",
    )?;
    println!(
        "  [PASS] RenderMode::Strict succeeded ({} lines, residuals preserved):\n",
        lines.len()
    );
    for line in &lines {
        println!("    {line}");
    }
    Ok(())
}
