//! Protocol-specific (routing, FHRP, management, PKI) cryptographic remediation plans.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{NeutralDeviceConfig, SnmpV3SecurityLevel};
use hier_config_topology::NetworkSnapshot;

use super::remediation::{
    CryptoDeviceStageCommands, CryptoPlanCoordination, CryptoRemediationDialect,
    CryptoRemediationStage, CryptoUpgradePlan, build_rollback_stages, device_dialect,
    summarize_findings_meta,
};
use super::{CryptoFinding, CryptoFindingKind};

fn build_ip_to_node_map(snapshot: &NetworkSnapshot) -> BTreeMap<IpAddr, String> {
    let mut map = BTreeMap::new();
    for (node, dev) in snapshot.devices() {
        for iface in dev.neutral.interfaces.values() {
            for net in iface.ipv4_addresses() {
                map.insert(IpAddr::V4(net.addr()), node.clone());
            }
            for net in iface.ipv6_addresses() {
                map.insert(IpAddr::V6(net.addr()), node.clone());
            }
        }
    }
    map
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn synthesize_routing_plans(
    snapshot: &NetworkSnapshot,
    findings: &[CryptoFinding],
    out: &mut Vec<CryptoUpgradePlan>,
) {
    let routing: Vec<&CryptoFinding> = findings
        .iter()
        .filter(|f| {
            f.domain == "routing"
                && matches!(
                    f.kind,
                    CryptoFindingKind::MissingRoutingAuth | CryptoFindingKind::WeakRoutingAuth
                )
        })
        .collect();
    if routing.is_empty() {
        return;
    }

    let ip_to_node = build_ip_to_node_map(snapshot);

    // 3a. BGP peer-coordinated TCP-AO migration
    let mut bgp_groups: BTreeMap<String, Vec<&CryptoFinding>> = BTreeMap::new();
    let mut igp_groups: BTreeMap<&str, Vec<&CryptoFinding>> = BTreeMap::new();

    for f in routing {
        if let Some(peer_str) = f.resource.strip_prefix("bgp:") {
            let group_key = if let Ok(peer_ip) = peer_str.parse::<IpAddr>()
                && let Some(peer_node) = ip_to_node.get(&peer_ip)
                && peer_node != &f.node
            {
                let (a, b) = if f.node.as_str() <= peer_node.as_str() {
                    (f.node.as_str(), peer_node.as_str())
                } else {
                    (peer_node.as_str(), f.node.as_str())
                };
                format!("peer:{a}<->{b}")
            } else {
                format!("single:{}:{peer_str}", f.node)
            };
            bgp_groups.entry(group_key).or_default().push(f);
        } else if f.resource.starts_with("ospf") {
            igp_groups.entry("ospf").or_default().push(f);
        } else if f.resource.starts_with("isis") {
            igp_groups.entry("isis").or_default().push(f);
        } else if f.resource.starts_with("eigrp") {
            igp_groups.entry("eigrp").or_default().push(f);
        }
    }

    for (group_key, group_findings) in bgp_groups {
        let mut nodes: Vec<String> = group_findings
            .iter()
            .map(|f| f.node.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        nodes.sort();
        let coordination = if nodes.len() >= 2 {
            CryptoPlanCoordination::PeerCoordinated
        } else {
            CryptoPlanCoordination::SingleDevice
        };

        let mut s1_devs = Vec::new();
        let mut s2_devs = Vec::new();
        let mut s3_devs = Vec::new();

        for node in &nodes {
            let dialect = device_dialect(snapshot, node);
            let node_bgp: Vec<&CryptoFinding> = group_findings
                .iter()
                .copied()
                .filter(|f| &f.node == node)
                .collect();
            let local_asn = snapshot
                .device(node)
                .and_then(|d| d.neutral.routing.bgp_processes.first())
                .map_or(65_000, |p| p.local_as);

            let (s1_rem, s1_rb) = bgp_stage1_keychain(dialect);
            s1_devs.push(CryptoDeviceStageCommands {
                node: node.clone(),
                dialect,
                remediation_commands: s1_rem,
                rollback_commands: s1_rb,
            });

            let mut s2_rem = Vec::new();
            let mut s2_rb = Vec::new();
            let mut s3_rem = Vec::new();
            let mut s3_rb = Vec::new();
            for f in &node_bgp {
                let peer_ip = f.resource.strip_prefix("bgp:").unwrap_or("0.0.0.0");
                let (c2_rem, c2_rb) = bgp_stage2_apply_ao(dialect, local_asn, peer_ip);
                s2_rem.extend(c2_rem);
                s2_rb.extend(c2_rb);
                if f.kind == CryptoFindingKind::WeakRoutingAuth {
                    let (c3_rem, c3_rb) = bgp_stage3_remove_md5(dialect, local_asn, peer_ip);
                    s3_rem.extend(c3_rem);
                    s3_rb.extend(c3_rb);
                }
            }
            s2_devs.push(CryptoDeviceStageCommands {
                node: node.clone(),
                dialect,
                remediation_commands: s2_rem,
                rollback_commands: s2_rb,
            });
            if !s3_rem.is_empty() {
                s3_devs.push(CryptoDeviceStageCommands {
                    node: node.clone(),
                    dialect,
                    remediation_commands: s3_rem,
                    rollback_commands: s3_rb,
                });
            }
        }

        let mut stages = vec![
            CryptoRemediationStage {
                stage_number: 1,
                title: "Stage BGP TCP-AO HMAC-SHA-256 key-chain on peering router(s)".to_string(),
                rationale: "Creates the RFC 5925 TCP-AO key-chain with overlapping send/accept lifetime before modifying active BGP neighbor sessions.".to_string(),
                verification_check: "Verify key chain HCFG_BGP_AO is active with HMAC-SHA-256 on all peering routers".to_string(),
                device_commands: s1_devs,
            },
            CryptoRemediationStage {
                stage_number: 2,
                title: "Bind BGP TCP-AO key-chain to neighbor session(s)".to_string(),
                rationale: "Transitions BGP session authentication to TCP-AO synchronously across peers.".to_string(),
                verification_check: "Verify BGP neighbor session is Established with TCP-AO active".to_string(),
                device_commands: s2_devs,
            },
        ];
        if !s3_devs.is_empty() {
            stages.push(CryptoRemediationStage {
                stage_number: 3,
                title: "Remove legacy BGP TCP MD5 password configuration".to_string(),
                rationale: "Removes deprecated RFC 2385 MD5 password once TCP-AO peering is verified Established.".to_string(),
                verification_check: "Verify BGP session remains Established with zero MD5 fallback".to_string(),
                device_commands: s3_devs,
            });
        }

        let rollback_stages = build_rollback_stages(&stages);
        let (finding_kinds, resources, max_severity, compliance_profiles) =
            summarize_findings_meta(&group_findings);
        out.push(CryptoUpgradePlan {
            plan_id: format!("routing-bgp:{group_key}"),
            title: format!("BGP TCP-AO HMAC-SHA-256 upgrade ({})", nodes.join(", ")),
            domain: "routing".to_string(),
            coordination,
            nodes,
            finding_kinds,
            resources,
            max_severity,
            compliance_profiles,
            hitless: true,
            stages,
            rollback_stages,
        });
    }

    // 3b. IGP (OSPF / IS-IS / EIGRP) HMAC-SHA-256 key-chain rollover
    for (proto, proto_findings) in igp_groups {
        let mut nodes: Vec<String> = proto_findings
            .iter()
            .map(|f| f.node.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        nodes.sort();
        let coordination = if nodes.len() >= 2 {
            CryptoPlanCoordination::PeerCoordinated
        } else {
            CryptoPlanCoordination::SingleDevice
        };
        let chain_name = format!("HCFG_{}_SHA256", proto.to_ascii_uppercase());

        let mut s1_devs = Vec::new();
        let mut s2_devs = Vec::new();
        for node in &nodes {
            let dialect = device_dialect(snapshot, node);
            let (s1_rem, s1_rb) = keychain_stage1_create(dialect, &chain_name);
            let (s2_rem, s2_rb) = igp_stage2_bind_keychain(dialect, proto, &chain_name);
            s1_devs.push(CryptoDeviceStageCommands {
                node: node.clone(),
                dialect,
                remediation_commands: s1_rem,
                rollback_commands: s1_rb,
            });
            s2_devs.push(CryptoDeviceStageCommands {
                node: node.clone(),
                dialect,
                remediation_commands: s2_rem,
                rollback_commands: s2_rb,
            });
        }

        let stages = vec![
            CryptoRemediationStage {
                stage_number: 1,
                title: format!(
                    "Deploy {} HMAC-SHA-256 key-chain ({chain_name}) on participating router(s)",
                    proto.to_ascii_uppercase()
                ),
                rationale: "Stages overlapping send/accept HMAC-SHA-256 key-chain before altering live IGP adjacencies.".to_string(),
                verification_check: format!("Verify key chain {chain_name} is valid on all participating routers"),
                device_commands: s1_devs,
            },
            CryptoRemediationStage {
                stage_number: 2,
                title: format!(
                    "Bind {chain_name} authentication to {} process/interfaces",
                    proto.to_ascii_uppercase()
                ),
                rationale: "Activates HMAC-SHA-256 authentication across peering routers and supersedes legacy MD5/cleartext auth.".to_string(),
                verification_check: format!("Verify all {} adjacencies remain FULL/UP with zero authentication drops", proto.to_ascii_uppercase()),
                device_commands: s2_devs,
            },
        ];
        let rollback_stages = build_rollback_stages(&stages);
        let (finding_kinds, resources, max_severity, compliance_profiles) =
            summarize_findings_meta(&proto_findings);
        out.push(CryptoUpgradePlan {
            plan_id: format!("routing-{proto}:{}", nodes.join("<->")),
            title: format!(
                "{} HMAC-SHA-256 authentication upgrade ({})",
                proto.to_ascii_uppercase(),
                nodes.join(", ")
            ),
            domain: "routing".to_string(),
            coordination,
            nodes,
            finding_kinds,
            resources,
            max_severity,
            compliance_profiles,
            hitless: true,
            stages,
            rollback_stages,
        });
    }
}

fn keychain_stage1_create(
    dialect: CryptoRemediationDialect,
    chain_name: &str,
) -> (Vec<String>, Vec<String>) {
    match dialect {
        CryptoRemediationDialect::CiscoIos
        | CryptoRemediationDialect::CiscoNxos
        | CryptoRemediationDialect::CiscoXr => (
            vec![
                format!("key chain {chain_name}"),
                "  key 1".to_string(),
                "    key-string <ROTATE_SECRET_KEY>".to_string(),
                "    cryptographic-algorithm hmac-sha-256".to_string(),
            ],
            vec![format!("no key chain {chain_name}")],
        ),
        CryptoRemediationDialect::AristaEos => (
            vec![
                format!("key chain {chain_name}"),
                "  key 1".to_string(),
                "    key-string <ROTATE_SECRET_KEY>".to_string(),
                "    cryptographic-algorithm hmac-sha256".to_string(),
            ],
            vec![format!("no key chain {chain_name}")],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![
                format!(
                    "set security authentication-key-chains key-chain {chain_name} key 1 secret \"<ROTATE_SECRET_KEY>\""
                ),
                format!(
                    "set security authentication-key-chains key-chain {chain_name} key 1 algorithm hmac-sha-256"
                ),
            ],
            vec![format!(
                "delete security authentication-key-chains key-chain {chain_name}"
            )],
        ),
        CryptoRemediationDialect::FortinetFortios
        | CryptoRemediationDialect::PanOs
        | CryptoRemediationDialect::Generic => (
            vec![format!(
                "add key-chain {chain_name} key 1 algorithm hmac-sha-256 secret <ROTATE_SECRET_KEY>"
            )],
            vec![format!("remove key-chain {chain_name}")],
        ),
    }
}

fn bgp_stage1_keychain(dialect: CryptoRemediationDialect) -> (Vec<String>, Vec<String>) {
    keychain_stage1_create(dialect, "HCFG_BGP_AO")
}

fn bgp_stage2_apply_ao(
    dialect: CryptoRemediationDialect,
    asn: u32,
    peer_ip: &str,
) -> (Vec<String>, Vec<String>) {
    match dialect {
        CryptoRemediationDialect::CiscoIos
        | CryptoRemediationDialect::CiscoNxos
        | CryptoRemediationDialect::AristaEos => (
            vec![
                format!("router bgp {asn}"),
                format!("  neighbor {peer_ip} ao HCFG_BGP_AO"),
            ],
            vec![
                format!("router bgp {asn}"),
                format!("  no neighbor {peer_ip} ao HCFG_BGP_AO"),
            ],
        ),
        CryptoRemediationDialect::CiscoXr => (
            vec![
                format!("router bgp {asn}"),
                format!("  neighbor {peer_ip}"),
                "    ao HCFG_BGP_AO".to_string(),
            ],
            vec![
                format!("router bgp {asn}"),
                format!("  neighbor {peer_ip}"),
                "    no ao HCFG_BGP_AO".to_string(),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![format!(
                "set protocols bgp group HCFG_PEERS neighbor {peer_ip} authentication-key-chain HCFG_BGP_AO"
            )],
            vec![format!(
                "delete protocols bgp group HCFG_PEERS neighbor {peer_ip} authentication-key-chain"
            )],
        ),
        CryptoRemediationDialect::FortinetFortios
        | CryptoRemediationDialect::PanOs
        | CryptoRemediationDialect::Generic => (
            vec![format!(
                "set bgp neighbor {peer_ip} tcp-ao-keychain HCFG_BGP_AO"
            )],
            vec![format!("unset bgp neighbor {peer_ip} tcp-ao-keychain")],
        ),
    }
}

fn bgp_stage3_remove_md5(
    dialect: CryptoRemediationDialect,
    asn: u32,
    peer_ip: &str,
) -> (Vec<String>, Vec<String>) {
    match dialect {
        CryptoRemediationDialect::CiscoIos
        | CryptoRemediationDialect::CiscoNxos
        | CryptoRemediationDialect::AristaEos => (
            vec![
                format!("router bgp {asn}"),
                format!("  no neighbor {peer_ip} password"),
            ],
            vec![
                format!("router bgp {asn}"),
                format!("  neighbor {peer_ip} password <PREVIOUS_MD5_SECRET>"),
            ],
        ),
        CryptoRemediationDialect::CiscoXr => (
            vec![
                format!("router bgp {asn}"),
                format!("  neighbor {peer_ip}"),
                "    no password".to_string(),
            ],
            vec![
                format!("router bgp {asn}"),
                format!("  neighbor {peer_ip}"),
                "    password <PREVIOUS_MD5_SECRET>".to_string(),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![format!(
                "delete protocols bgp group HCFG_PEERS neighbor {peer_ip} authentication-key"
            )],
            vec![format!(
                "set protocols bgp group HCFG_PEERS neighbor {peer_ip} authentication-key \"<PREVIOUS_MD5_SECRET>\""
            )],
        ),
        CryptoRemediationDialect::FortinetFortios
        | CryptoRemediationDialect::PanOs
        | CryptoRemediationDialect::Generic => (
            vec![format!("unset bgp neighbor {peer_ip} md5-password")],
            vec![format!(
                "set bgp neighbor {peer_ip} md5-password <PREVIOUS_MD5_SECRET>"
            )],
        ),
    }
}

fn igp_stage2_bind_keychain(
    dialect: CryptoRemediationDialect,
    proto: &str,
    chain_name: &str,
) -> (Vec<String>, Vec<String>) {
    match (dialect, proto) {
        (CryptoRemediationDialect::JuniperJunos, "ospf") => (
            vec![format!(
                "set protocols ospf area 0.0.0.0 interface all authentication key-chain {chain_name}"
            )],
            vec![
                "delete protocols ospf area 0.0.0.0 interface all authentication key-chain"
                    .to_string(),
            ],
        ),
        (CryptoRemediationDialect::JuniperJunos, "isis") => (
            vec![format!(
                "set protocols isis level 2 authentication-key-chain {chain_name}"
            )],
            vec!["delete protocols isis level 2 authentication-key-chain".to_string()],
        ),
        (
            CryptoRemediationDialect::CiscoIos
            | CryptoRemediationDialect::CiscoNxos
            | CryptoRemediationDialect::CiscoXr
            | CryptoRemediationDialect::AristaEos,
            "ospf",
        ) => (
            vec![format!("ip ospf authentication key-chain {chain_name}")],
            vec!["no ip ospf authentication key-chain".to_string()],
        ),
        (
            CryptoRemediationDialect::CiscoIos
            | CryptoRemediationDialect::CiscoNxos
            | CryptoRemediationDialect::CiscoXr
            | CryptoRemediationDialect::AristaEos,
            "isis",
        ) => (
            vec![
                format!("isis authentication key-chain {chain_name}"),
                "isis authentication mode md5".to_string(),
            ],
            vec![
                "no isis authentication key-chain".to_string(),
                "no isis authentication mode".to_string(),
            ],
        ),
        (
            CryptoRemediationDialect::CiscoIos
            | CryptoRemediationDialect::CiscoNxos
            | CryptoRemediationDialect::CiscoXr
            | CryptoRemediationDialect::AristaEos,
            "eigrp",
        ) => (
            vec![
                format!("authentication key-chain {chain_name}"),
                "authentication mode hmac-sha-256 <ROTATE_SECRET_KEY>".to_string(),
            ],
            vec![
                "no authentication key-chain".to_string(),
                "no authentication mode hmac-sha-256".to_string(),
            ],
        ),
        _ => (
            vec![format!(
                "set {proto} authentication key-chain {chain_name} algorithm hmac-sha-256"
            )],
            vec![format!("unset {proto} authentication key-chain")],
        ),
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn synthesize_fhrp_plans(
    snapshot: &NetworkSnapshot,
    findings: &[CryptoFinding],
    out: &mut Vec<CryptoUpgradePlan>,
) {
    let fhrp: Vec<&CryptoFinding> = findings
        .iter()
        .filter(|f| {
            f.domain == "fhrp"
                && matches!(
                    f.kind,
                    CryptoFindingKind::MissingFhrpAuth | CryptoFindingKind::WeakFhrpAuth
                )
        })
        .collect();
    if fhrp.is_empty() {
        return;
    }

    // Group FHRP peers by (protocol, group_id, virtual_ip) so HSRP/VRRP pairs coordinate together.
    let mut groups: BTreeMap<String, Vec<(&CryptoFinding, String, String, u16)>> = BTreeMap::new();
    for f in fhrp {
        let mut parts = f.resource.splitn(3, ':');
        let proto = parts.next().unwrap_or("hsrp").to_string();
        let iface = parts.next().unwrap_or("Vlan1").to_string();
        let group_id: u16 = parts.next().and_then(|g| g.parse().ok()).unwrap_or(1);
        let vip = snapshot
            .device(&f.node)
            .and_then(|d| d.neutral.interfaces.get(&iface))
            .and_then(|i| {
                i.fhrp_groups()
                    .iter()
                    .find(|g| g.group_id == group_id)
                    .map(|g| g.virtual_ip.to_string())
            })
            .unwrap_or_else(|| format!("{}:{}", f.node, iface));
        let key = format!("{proto}:{group_id}:{vip}");
        groups
            .entry(key)
            .or_default()
            .push((f, proto, iface, group_id));
    }

    for (key, entries) in groups {
        let group_findings: Vec<&CryptoFinding> = entries.iter().map(|(f, _, _, _)| *f).collect();
        let mut nodes: Vec<String> = entries
            .iter()
            .map(|(f, _, _, _)| f.node.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        nodes.sort();
        let coordination = if nodes.len() >= 2 {
            CryptoPlanCoordination::PeerCoordinated
        } else {
            CryptoPlanCoordination::SingleDevice
        };

        let mut s1_devs = Vec::new();
        let mut s2_devs = Vec::new();
        for node in &nodes {
            let dialect = device_dialect(snapshot, node);
            let (s1_rem, s1_rb) = keychain_stage1_create(dialect, "HCFG_FHRP_SHA256");
            s1_devs.push(CryptoDeviceStageCommands {
                node: node.clone(),
                dialect,
                remediation_commands: s1_rem,
                rollback_commands: s1_rb,
            });

            let mut s2_rem = Vec::new();
            let mut s2_rb = Vec::new();
            for (f, proto, iface, group_id) in &entries {
                if &f.node == node {
                    let (rem, rb) = fhrp_stage2_bind(dialect, proto, iface, *group_id);
                    s2_rem.extend(rem);
                    s2_rb.extend(rb);
                }
            }
            s2_devs.push(CryptoDeviceStageCommands {
                node: node.clone(),
                dialect,
                remediation_commands: s2_rem,
                rollback_commands: s2_rb,
            });
        }

        let stages = vec![
            CryptoRemediationStage {
                stage_number: 1,
                title: "Stage FHRP SHA-256 key-chain (HCFG_FHRP_SHA256) on gateway peer(s)".to_string(),
                rationale: "Prepares identical authentication key-chains on active and standby gateways before switching group authentication.".to_string(),
                verification_check: "Verify key chain HCFG_FHRP_SHA256 is active on all FHRP peers".to_string(),
                device_commands: s1_devs,
            },
            CryptoRemediationStage {
                stage_number: 2,
                title: "Bind SHA-256 key-chain authentication to FHRP group(s)".to_string(),
                rationale: "Applies key-chain auth across standby then active gateway without active-gateway preemption.".to_string(),
                verification_check: "Verify HSRP/VRRP active/standby state is stable with zero authentication mismatches".to_string(),
                device_commands: s2_devs,
            },
        ];
        let rollback_stages = build_rollback_stages(&stages);
        let (finding_kinds, resources, max_severity, compliance_profiles) =
            summarize_findings_meta(&group_findings);
        out.push(CryptoUpgradePlan {
            plan_id: format!("fhrp:{key}"),
            title: format!("FHRP SHA-256 authentication upgrade ({key})"),
            domain: "fhrp".to_string(),
            coordination,
            nodes,
            finding_kinds,
            resources,
            max_severity,
            compliance_profiles,
            hitless: true,
            stages,
            rollback_stages,
        });
    }
}

fn fhrp_stage2_bind(
    dialect: CryptoRemediationDialect,
    proto: &str,
    iface: &str,
    group_id: u16,
) -> (Vec<String>, Vec<String>) {
    match (dialect, proto) {
        (
            CryptoRemediationDialect::CiscoIos
            | CryptoRemediationDialect::CiscoNxos
            | CryptoRemediationDialect::CiscoXr
            | CryptoRemediationDialect::AristaEos,
            "hsrp",
        ) => (
            vec![
                format!("interface {iface}"),
                format!("  standby {group_id} authentication md5 key-chain HCFG_FHRP_SHA256"),
            ],
            vec![
                format!("interface {iface}"),
                format!("  no standby {group_id} authentication md5 key-chain HCFG_FHRP_SHA256"),
            ],
        ),
        (
            CryptoRemediationDialect::CiscoIos
            | CryptoRemediationDialect::CiscoNxos
            | CryptoRemediationDialect::CiscoXr
            | CryptoRemediationDialect::AristaEos,
            _,
        ) => (
            vec![
                format!("interface {iface}"),
                format!("  vrrp {group_id} authentication md5 key-chain HCFG_FHRP_SHA256"),
            ],
            vec![
                format!("interface {iface}"),
                format!("  no vrrp {group_id} authentication md5 key-chain HCFG_FHRP_SHA256"),
            ],
        ),
        (CryptoRemediationDialect::JuniperJunos, _) => (
            vec![format!(
                "set interfaces {iface} unit 0 family inet address vrrp-group {group_id} authentication-type md5 authentication-key \"<ROTATE_SECRET_KEY>\""
            )],
            vec![format!(
                "delete interfaces {iface} unit 0 family inet address vrrp-group {group_id} authentication-type"
            )],
        ),
        _ => (
            vec![format!(
                "set fhrp {proto} interface {iface} group {group_id} key-chain HCFG_FHRP_SHA256"
            )],
            vec![format!(
                "unset fhrp {proto} interface {iface} group {group_id} key-chain"
            )],
        ),
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn synthesize_management_plans(
    snapshot: &NetworkSnapshot,
    findings: &[CryptoFinding],
    out: &mut Vec<CryptoUpgradePlan>,
) {
    let mut grouped: BTreeMap<(String, &'static str), Vec<&CryptoFinding>> = BTreeMap::new();
    for f in findings {
        if f.domain != "management" {
            continue;
        }
        let subsys = match f.kind {
            CryptoFindingKind::SshV1Enabled | CryptoFindingKind::WeakSshAlgorithm => "ssh",
            CryptoFindingKind::CleartextManagementProtocol => "cleartext-access",
            CryptoFindingKind::WeakSnmpVersion | CryptoFindingKind::WeakSnmpV3Crypto => "snmp",
            CryptoFindingKind::WeakTlsConfig => "tls",
            _ => continue,
        };
        grouped.entry((f.node.clone(), subsys)).or_default().push(f);
    }

    for ((node, subsys), sub_findings) in grouped {
        let dialect = device_dialect(snapshot, &node);
        let stages = match subsys {
            "ssh" => build_ssh_hardening_stages(&node, dialect),
            "cleartext-access" => build_cleartext_hardening_stages(&node, dialect, &sub_findings),
            "snmp" => build_snmp_hardening_stages(&node, dialect, snapshot.device(&node)),
            "tls" => build_tls_hardening_stages(&node, dialect, &sub_findings),
            _ => continue,
        };
        let rollback_stages = build_rollback_stages(&stages);
        let (finding_kinds, resources, max_severity, compliance_profiles) =
            summarize_findings_meta(&sub_findings);

        let title = match subsys {
            "ssh" => format!("SSHv2 & strong algorithm hardening on {node}"),
            "cleartext-access" => {
                format!("Disable cleartext Telnet/HTTP management access on {node}")
            }
            "snmp" => format!("SNMPv3 authPriv (SHA-256 + AES-256) upgrade on {node}"),
            "tls" => format!("TLS 1.2+/1.3 AEAD cipher hardening on {node}"),
            _ => format!("Management plane hardening ({subsys}) on {node}"),
        };

        out.push(CryptoUpgradePlan {
            plan_id: format!("mgmt:{node}:{subsys}"),
            title,
            domain: "management".to_string(),
            coordination: CryptoPlanCoordination::SingleDevice,
            nodes: vec![node],
            finding_kinds,
            resources,
            max_severity,
            compliance_profiles,
            hitless: true,
            stages,
            rollback_stages,
        });
    }
}

#[allow(clippy::too_many_lines)]
fn build_ssh_hardening_stages(
    node: &str,
    dialect: CryptoRemediationDialect,
) -> Vec<CryptoRemediationStage> {
    let (rem, rb) = match dialect {
        CryptoRemediationDialect::CiscoIos => (
            vec![
                "ip ssh version 2".to_string(),
                "ip ssh server algorithm encryption aes256-gcm aes128-gcm aes256-ctr".to_string(),
                "ip ssh server algorithm kex ecdh-sha2-nistp384 diffie-hellman-group16-sha512".to_string(),
                "ip ssh server algorithm mac hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com".to_string(),
                "ip ssh server algorithm hostkey rsa-sha2-512 rsa-sha2-256".to_string(),
            ],
            vec![
                "no ip ssh server algorithm hostkey".to_string(),
                "no ip ssh server algorithm mac".to_string(),
                "no ip ssh server algorithm kex".to_string(),
                "no ip ssh server algorithm encryption".to_string(),
                "no ip ssh version 2".to_string(),
            ],
        ),
        CryptoRemediationDialect::CiscoNxos => (
            vec![
                "feature ssh".to_string(),
                "ssh key rsa 3072 force".to_string(),
                "ssh cipher aes256-gcm@openssh.com aes256-ctr".to_string(),
                "ssh mac hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com".to_string(),
            ],
            vec![
                "no ssh mac".to_string(),
                "no ssh cipher".to_string(),
            ],
        ),
        CryptoRemediationDialect::AristaEos => (
            vec![
                "management ssh".to_string(),
                "  cipher aes256-gcm@openssh.com aes256-ctr".to_string(),
                "  key-exchange curve25519-sha256 ecdh-sha2-nistp384".to_string(),
                "  mac hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com".to_string(),
                "  hostkey server ssh-ed25519 rsa-sha2-512".to_string(),
            ],
            vec![
                "management ssh".to_string(),
                "  no hostkey server".to_string(),
                "  no mac".to_string(),
                "  no key-exchange".to_string(),
                "  no cipher".to_string(),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![
                "set system services ssh protocol-version v2".to_string(),
                "set system services ssh ciphers [ aes256-gcm@openssh.com aes256-ctr ]".to_string(),
                "set system services ssh key-exchange [ curve25519-sha256 ecdh-sha2-nistp384 ]".to_string(),
                "set system services ssh macs [ hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com ]".to_string(),
            ],
            vec![
                "delete system services ssh macs".to_string(),
                "delete system services ssh key-exchange".to_string(),
                "delete system services ssh ciphers".to_string(),
                "delete system services ssh protocol-version".to_string(),
            ],
        ),
        CryptoRemediationDialect::CiscoXr => (
            vec![
                "ssh server v2".to_string(),
                "ssh server algorithms cipher aes256-gcm@openssh.com aes256-ctr".to_string(),
                "ssh server algorithms kex ecdh-sha2-nistp384".to_string(),
                "ssh server algorithms mac hmac-sha2-256".to_string(),
            ],
            vec![
                "no ssh server algorithms mac".to_string(),
                "no ssh server algorithms kex".to_string(),
                "no ssh server algorithms cipher".to_string(),
                "no ssh server v2".to_string(),
            ],
        ),
        CryptoRemediationDialect::FortinetFortios => (
            vec![
                "config system global".to_string(),
                "  set admin-ssh-v1 disable".to_string(),
                "  set strong-crypto enable".to_string(),
                "end".to_string(),
            ],
            vec![
                "config system global".to_string(),
                "  set strong-crypto disable".to_string(),
                "  set admin-ssh-v1 enable".to_string(),
                "end".to_string(),
            ],
        ),
        CryptoRemediationDialect::PanOs => (
            vec![
                "set deviceconfig system ssh ciphers mgmt aes256-gcm".to_string(),
                "set deviceconfig system ssh kex mgmt ecdh-sha2-nistp384".to_string(),
                "set deviceconfig system ssh mac mgmt hmac-sha2-256".to_string(),
            ],
            vec![
                "delete deviceconfig system ssh mac mgmt".to_string(),
                "delete deviceconfig system ssh kex mgmt".to_string(),
                "delete deviceconfig system ssh ciphers mgmt".to_string(),
            ],
        ),
        CryptoRemediationDialect::Generic => (
            vec![
                "set ssh version 2".to_string(),
                "set ssh ciphers aes256-gcm@openssh.com aes256-ctr".to_string(),
                "set ssh kex curve25519-sha256 ecdh-sha2-nistp384".to_string(),
                "set ssh macs hmac-sha2-256-etm@openssh.com".to_string(),
            ],
            vec![
                "unset ssh macs".to_string(),
                "unset ssh kex".to_string(),
                "unset ssh ciphers".to_string(),
                "unset ssh version".to_string(),
            ],
        ),
    };

    vec![CryptoRemediationStage {
        stage_number: 1,
        title: "Enforce SSHv2 and AEAD/SHA-2 SSH algorithms".to_string(),
        rationale: "Disables SSHv1 downgrade and removes weak CBC/SHA-1/MD5/DSS algorithms while keeping active SSHv2 sessions intact.".to_string(),
        verification_check: format!("Open a new SSHv2 session to {node} and confirm aes256-gcm / SHA-2 negotiation before closing current session"),
        device_commands: vec![CryptoDeviceStageCommands {
            node: node.to_string(),
            dialect,
            remediation_commands: rem,
            rollback_commands: rb,
        }],
    }]
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn build_cleartext_hardening_stages(
    node: &str,
    dialect: CryptoRemediationDialect,
    findings: &[&CryptoFinding],
) -> Vec<CryptoRemediationStage> {
    let mut vty_names = BTreeSet::new();
    let mut has_telnet_daemon = false;
    let mut has_http_api = false;
    let mut has_web_mgmt = false;

    for f in findings {
        if let Some(vty) = f.resource.strip_prefix("vty:") {
            vty_names.insert(vty.to_string());
        } else if f.resource == "telnet" {
            has_telnet_daemon = true;
        } else if f.resource == "api:http" {
            has_http_api = true;
        } else if f.resource == "web-management" {
            has_web_mgmt = true;
        }
    }

    let mut s1_rem = Vec::new();
    let mut s1_rb = Vec::new();
    let mut s2_rem = Vec::new();
    let mut s2_rb = Vec::new();

    match dialect {
        CryptoRemediationDialect::CiscoIos => {
            s1_rem.push("ip ssh version 2".to_string());
            s1_rb.push("no ip ssh version 2".to_string());
            if has_http_api || has_web_mgmt {
                s1_rem.push("ip http secure-server".to_string());
                s1_rb.push("no ip http secure-server".to_string());
            }
            for vty in &vty_names {
                s2_rem.push(format!("line {vty}"));
                s2_rem.push("  transport input ssh".to_string());
                s2_rb.push(format!("line {vty}"));
                s2_rb.push("  transport input telnet ssh".to_string());
            }
            if has_http_api || has_web_mgmt {
                s2_rem.push("no ip http server".to_string());
                s2_rb.push("ip http server".to_string());
            }
            if has_telnet_daemon {
                s2_rem.push("no service tcp-small-servers".to_string());
                s2_rb.push("service tcp-small-servers".to_string());
            }
        }
        CryptoRemediationDialect::CiscoNxos => {
            s1_rem.push("feature ssh".to_string());
            s1_rb.push("no feature ssh".to_string());
            if has_telnet_daemon || !vty_names.is_empty() {
                s2_rem.push("no feature telnet".to_string());
                s2_rb.push("feature telnet".to_string());
            }
            if has_http_api || has_web_mgmt {
                s2_rem.push("no feature http-server".to_string());
                s2_rb.push("feature http-server".to_string());
            }
        }
        CryptoRemediationDialect::AristaEos => {
            s1_rem.push("management ssh".to_string());
            s1_rem.push("  no shutdown".to_string());
            s1_rb.push("management ssh".to_string());
            s1_rb.push("  shutdown".to_string());
            if has_telnet_daemon || !vty_names.is_empty() {
                s2_rem.push("no management telnet".to_string());
                s2_rb.push("management telnet".to_string());
            }
            if has_http_api || has_web_mgmt {
                s2_rem.push("management api http-commands".to_string());
                s2_rem.push("  no protocol http".to_string());
                s2_rem.push("  protocol https".to_string());
                s2_rb.push("management api http-commands".to_string());
                s2_rb.push("  protocol http".to_string());
            }
        }
        CryptoRemediationDialect::JuniperJunos => {
            s1_rem.push("set system services ssh protocol-version v2".to_string());
            s1_rb.push("delete system services ssh protocol-version".to_string());
            if has_telnet_daemon || !vty_names.is_empty() {
                s2_rem.push("delete system services telnet".to_string());
                s2_rb.push("set system services telnet".to_string());
            }
            if has_http_api || has_web_mgmt {
                s2_rem.push("delete system services web-management http".to_string());
                s2_rem.push(
                    "set system services web-management https system-generated-certificate"
                        .to_string(),
                );
                s2_rb.push("set system services web-management http".to_string());
                s2_rb.push("delete system services web-management https".to_string());
            }
        }
        CryptoRemediationDialect::CiscoXr => {
            s1_rem.push("ssh server v2".to_string());
            s1_rb.push("no ssh server v2".to_string());
            if has_telnet_daemon || !vty_names.is_empty() {
                s2_rem.push("no telnet vrf default ipv4 server".to_string());
                s2_rb.push("telnet vrf default ipv4 server max-servers 10".to_string());
            }
            if has_http_api || has_web_mgmt {
                s2_rem.push("no http server".to_string());
                s2_rb.push("http server".to_string());
            }
        }
        CryptoRemediationDialect::FortinetFortios => {
            s1_rem.push("config system global".to_string());
            s1_rem.push("  set strong-crypto enable".to_string());
            s1_rem.push("end".to_string());
            s1_rb.push("config system global".to_string());
            s1_rb.push("  set strong-crypto disable".to_string());
            s1_rb.push("end".to_string());
            s2_rem.push("config system interface".to_string());
            s2_rem.push("  edit \"mgmt\"".to_string());
            s2_rem.push("    set allowaccess https ssh".to_string());
            s2_rem.push("  next".to_string());
            s2_rem.push("end".to_string());
            s2_rb.push("config system interface".to_string());
            s2_rb.push("  edit \"mgmt\"".to_string());
            s2_rb.push("    set allowaccess https http ssh telnet".to_string());
            s2_rb.push("  next".to_string());
            s2_rb.push("end".to_string());
        }
        CryptoRemediationDialect::PanOs => {
            s1_rem.push("set deviceconfig system service disable-https no".to_string());
            s1_rem.push("set deviceconfig system service disable-ssh no".to_string());
            s1_rb.push("delete deviceconfig system service disable-https".to_string());
            s1_rb.push("delete deviceconfig system service disable-ssh".to_string());
            if has_telnet_daemon || !vty_names.is_empty() {
                s2_rem.push("set deviceconfig system service disable-telnet yes".to_string());
                s2_rb.push("set deviceconfig system service disable-telnet no".to_string());
            }
            if has_http_api || has_web_mgmt {
                s2_rem.push("set deviceconfig system service disable-http yes".to_string());
                s2_rb.push("set deviceconfig system service disable-http no".to_string());
            }
        }
        CryptoRemediationDialect::Generic => {
            s1_rem.push("enable ssh version 2".to_string());
            s1_rb.push("disable ssh version 2".to_string());
            if has_telnet_daemon || !vty_names.is_empty() {
                s2_rem.push("disable telnet".to_string());
                s2_rb.push("enable telnet".to_string());
            }
            if has_http_api || has_web_mgmt {
                s2_rem.push("disable http-management".to_string());
                s2_rem.push("enable https-management".to_string());
                s2_rb.push("enable http-management".to_string());
                s2_rb.push("disable https-management".to_string());
            }
        }
    }

    vec![
        CryptoRemediationStage {
            stage_number: 1,
            title: "Ensure encrypted SSHv2 / HTTPS management transport is active".to_string(),
            rationale: "Verifies encrypted management access is reachable before removing cleartext listeners to prevent operator lockout.".to_string(),
            verification_check: format!("Confirm SSHv2 (and HTTPS if applicable) login succeeds on {node}"),
            device_commands: vec![CryptoDeviceStageCommands {
                node: node.to_string(),
                dialect,
                remediation_commands: s1_rem,
                rollback_commands: s1_rb,
            }],
        },
        CryptoRemediationStage {
            stage_number: 2,
            title: "Disable cleartext Telnet and HTTP management listeners".to_string(),
            rationale: "Eliminates cleartext credential exposure on VTY lines and management APIs.".to_string(),
            verification_check: format!("Confirm Telnet (TCP/23) and HTTP (TCP/80) are refused on {node} while SSHv2/HTTPS succeed"),
            device_commands: vec![CryptoDeviceStageCommands {
                node: node.to_string(),
                dialect,
                remediation_commands: s2_rem,
                rollback_commands: s2_rb,
            }],
        },
    ]
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn build_snmp_hardening_stages(
    node: &str,
    dialect: CryptoRemediationDialect,
    dev: Option<&NeutralDeviceConfig>,
) -> Vec<CryptoRemediationStage> {
    let mut legacy_groups = Vec::new();
    let mut legacy_users = Vec::new();
    let mut community_count = 0usize;
    if let Some(d) = dev {
        let snmp = &d.neutral.effective_management().observability.snmp;
        community_count = snmp.communities.len();
        for g in &snmp.v3_groups {
            if g.security_level != SnmpV3SecurityLevel::AuthPriv {
                legacy_groups.push(g.name.clone());
            }
        }
        for u in &snmp.v3_users {
            let auth = u
                .auth_protocol
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            let priv_p = u
                .priv_protocol
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            if auth.is_empty()
                || auth.contains("md5")
                || matches!(auth.as_str(), "sha" | "sha1" | "sha-1")
                || priv_p.is_empty()
                || priv_p.contains("des")
            {
                legacy_users.push((u.username.clone(), u.group.clone()));
            }
        }
    }

    let (s1_rem, s1_rb) = match dialect {
        CryptoRemediationDialect::CiscoIos | CryptoRemediationDialect::CiscoXr => (
            vec![
                "snmp-server group HCFG_SNMPV3_GRP v3 priv".to_string(),
                "snmp-server user HCFG_SNMPV3_OPS HCFG_SNMPV3_GRP v3 auth sha 256 <ROTATE_AUTH_KEY> priv aes 256 <ROTATE_PRIV_KEY>".to_string(),
            ],
            vec![
                "no snmp-server user HCFG_SNMPV3_OPS HCFG_SNMPV3_GRP v3".to_string(),
                "no snmp-server group HCFG_SNMPV3_GRP v3 priv".to_string(),
            ],
        ),
        CryptoRemediationDialect::CiscoNxos => (
            vec![
                "snmp-server user HCFG_SNMPV3_OPS network-operator auth sha-256 <ROTATE_AUTH_KEY> priv aes-256 <ROTATE_PRIV_KEY>".to_string(),
            ],
            vec!["no snmp-server user HCFG_SNMPV3_OPS".to_string()],
        ),
        CryptoRemediationDialect::AristaEos => (
            vec![
                "snmp-server group HCFG_SNMPV3_GRP v3 priv".to_string(),
                "snmp-server user HCFG_SNMPV3_OPS HCFG_SNMPV3_GRP v3 auth sha256 <ROTATE_AUTH_KEY> priv aes256 <ROTATE_PRIV_KEY>".to_string(),
            ],
            vec![
                "no snmp-server user HCFG_SNMPV3_OPS HCFG_SNMPV3_GRP v3".to_string(),
                "no snmp-server group HCFG_SNMPV3_GRP v3 priv".to_string(),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![
                "set snmp v3 usm local-engine user HCFG_SNMPV3_OPS authentication-sha-256 authentication-password \"<ROTATE_AUTH_KEY>\"".to_string(),
                "set snmp v3 usm local-engine user HCFG_SNMPV3_OPS privacy-aes256 privacy-password \"<ROTATE_PRIV_KEY>\"".to_string(),
                "set snmp v3 vacm security-to-group security-model usm security-name HCFG_SNMPV3_OPS group HCFG_SNMPV3_GRP".to_string(),
                "set snmp v3 vacm access group HCFG_SNMPV3_GRP default-context-prefix security-model usm security-level privacy read-view all".to_string(),
            ],
            vec![
                "delete snmp v3 vacm access group HCFG_SNMPV3_GRP".to_string(),
                "delete snmp v3 vacm security-to-group security-model usm security-name HCFG_SNMPV3_OPS".to_string(),
                "delete snmp v3 usm local-engine user HCFG_SNMPV3_OPS".to_string(),
            ],
        ),
        CryptoRemediationDialect::FortinetFortios => (
            vec![
                "config system snmp user".to_string(),
                "  edit \"HCFG_SNMPV3_OPS\"".to_string(),
                "    set security-level auth-priv".to_string(),
                "    set auth-proto sha256".to_string(),
                "    set auth-pwd <ROTATE_AUTH_KEY>".to_string(),
                "    set priv-proto aes256".to_string(),
                "    set priv-pwd <ROTATE_PRIV_KEY>".to_string(),
                "  next".to_string(),
                "end".to_string(),
            ],
            vec![
                "config system snmp user".to_string(),
                "  delete \"HCFG_SNMPV3_OPS\"".to_string(),
                "end".to_string(),
            ],
        ),
        CryptoRemediationDialect::PanOs => (
            vec![
                "set deviceconfig system snmp-setting access-setting version v3 users HCFG_SNMPV3_OPS authpwd <ROTATE_AUTH_KEY> privpwd <ROTATE_PRIV_KEY>".to_string(),
            ],
            vec![
                "delete deviceconfig system snmp-setting access-setting version v3 users HCFG_SNMPV3_OPS".to_string(),
            ],
        ),
        CryptoRemediationDialect::Generic => (
            vec![
                "add snmpv3 group HCFG_SNMPV3_GRP security-level authPriv".to_string(),
                "add snmpv3 user HCFG_SNMPV3_OPS group HCFG_SNMPV3_GRP auth sha256 priv aes256".to_string(),
            ],
            vec![
                "remove snmpv3 user HCFG_SNMPV3_OPS".to_string(),
                "remove snmpv3 group HCFG_SNMPV3_GRP".to_string(),
            ],
        ),
    };

    let mut s2_rem = Vec::new();
    let mut s2_rb = Vec::new();
    match dialect {
        CryptoRemediationDialect::CiscoIos
        | CryptoRemediationDialect::CiscoNxos
        | CryptoRemediationDialect::CiscoXr
        | CryptoRemediationDialect::AristaEos => {
            if community_count > 0 {
                s2_rem.push("no snmp-server community <LEGACY_COMMUNITY>".to_string());
                s2_rb.push("snmp-server community <LEGACY_COMMUNITY> RO".to_string());
            }
            for (u, g) in &legacy_users {
                s2_rem.push(format!("no snmp-server user {u} {g} v3"));
                s2_rb.push(format!("snmp-server user {u} {g} v3"));
            }
            for g in &legacy_groups {
                s2_rem.push(format!("no snmp-server group {g} v3"));
                s2_rb.push(format!("snmp-server group {g} v3 noauth"));
            }
        }
        CryptoRemediationDialect::JuniperJunos => {
            if community_count > 0 {
                s2_rem.push("delete snmp community".to_string());
                s2_rb.push(
                    "set snmp community <LEGACY_COMMUNITY> authorization read-only".to_string(),
                );
            }
            for (u, _) in &legacy_users {
                s2_rem.push(format!("delete snmp v3 usm local-engine user {u}"));
                s2_rb.push(format!("set snmp v3 usm local-engine user {u}"));
            }
        }
        CryptoRemediationDialect::FortinetFortios => {
            if community_count > 0 {
                s2_rem.push("config system snmp community".to_string());
                s2_rem.push("  purge".to_string());
                s2_rem.push("end".to_string());
                s2_rb.push("config system snmp community".to_string());
                s2_rb.push("  edit 1".to_string());
                s2_rb.push("    set name <LEGACY_COMMUNITY>".to_string());
                s2_rb.push("  next".to_string());
                s2_rb.push("end".to_string());
            }
        }
        CryptoRemediationDialect::PanOs => {
            if community_count > 0 {
                s2_rem.push(
                    "delete deviceconfig system snmp-setting access-setting version v2c"
                        .to_string(),
                );
                s2_rb.push("set deviceconfig system snmp-setting access-setting version v2c snmp-community-string <LEGACY_COMMUNITY>".to_string());
            }
        }
        CryptoRemediationDialect::Generic => {
            if community_count > 0 {
                s2_rem.push("remove snmp-communities all".to_string());
                s2_rb.push("restore snmp-communities".to_string());
            }
            for (u, _) in &legacy_users {
                s2_rem.push(format!("remove snmpv3 user {u}"));
                s2_rb.push(format!("restore snmpv3 user {u}"));
            }
        }
    }

    let mut stages = vec![CryptoRemediationStage {
        stage_number: 1,
        title: "Provision SNMPv3 authPriv (SHA-256 + AES-256) group and USM user".to_string(),
        rationale: "Adds SNMPv3 authPriv credentials alongside legacy SNMP so monitoring collectors can migrate without telemetry gaps.".to_string(),
        verification_check: format!("Verify NMS snmpwalk succeeds against {node} using HCFG_SNMPV3_OPS (SHA-256 / AES-256)"),
        device_commands: vec![CryptoDeviceStageCommands {
            node: node.to_string(),
            dialect,
            remediation_commands: s1_rem,
            rollback_commands: s1_rb,
        }],
    }];
    if !s2_rem.is_empty() {
        stages.push(CryptoRemediationStage {
            stage_number: 2,
            title: "Remove legacy SNMPv1/v2c communities and weak SNMPv3 groups/users".to_string(),
            rationale: "Decommissions unencrypted SNMPv1/v2c and weak MD5/DES/noAuthNoPriv SNMPv3 access once NMS cutover is confirmed.".to_string(),
            verification_check: format!("Verify legacy SNMPv1/v2c queries fail while SNMPv3 authPriv polling succeeds on {node}"),
            device_commands: vec![CryptoDeviceStageCommands {
                node: node.to_string(),
                dialect,
                remediation_commands: s2_rem,
                rollback_commands: s2_rb,
            }],
        });
    }
    stages
}

fn build_tls_hardening_stages(
    node: &str,
    dialect: CryptoRemediationDialect,
    findings: &[&CryptoFinding],
) -> Vec<CryptoRemediationStage> {
    let profiles: Vec<String> = findings
        .iter()
        .filter_map(|f| f.resource.strip_prefix("tls:").map(ToString::to_string))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let prof_list = if profiles.is_empty() {
        vec!["DEFAULT_TLS".to_string()]
    } else {
        profiles
    };

    let mut rem = Vec::new();
    let mut rb = Vec::new();
    for prof in &prof_list {
        match dialect {
            CryptoRemediationDialect::AristaEos => {
                rem.push("management security".to_string());
                rem.push(format!("  ssl profile {prof}"));
                rem.push("    tls versions 1.2".to_string());
                rem.push("    cipher-list HIGH:!aNULL:!MD5:!3DES:!RC4".to_string());
                rb.push("management security".to_string());
                rb.push(format!("  ssl profile {prof}"));
                rb.push("    no tls versions".to_string());
                rb.push("    no cipher-list".to_string());
            }
            CryptoRemediationDialect::CiscoIos
            | CryptoRemediationDialect::CiscoNxos
            | CryptoRemediationDialect::CiscoXr => {
                rem.push("ip http tls-version TLSv1.2".to_string());
                rem.push("ip http secure-ciphersuite ecdhe-ecdsa-aes-256-gcm-sha384".to_string());
                rb.push("no ip http secure-ciphersuite".to_string());
                rb.push("no ip http tls-version".to_string());
            }
            CryptoRemediationDialect::JuniperJunos => {
                rem.push(format!(
                    "set services ssl initiation profile {prof} protocol-version tls12"
                ));
                rem.push(format!(
                    "set services ssl initiation profile {prof} preferred-ciphers strong"
                ));
                rb.push(format!(
                    "delete services ssl initiation profile {prof} preferred-ciphers"
                ));
                rb.push(format!(
                    "delete services ssl initiation profile {prof} protocol-version"
                ));
            }
            CryptoRemediationDialect::FortinetFortios => {
                rem.push("config system global".to_string());
                rem.push("  set ssl-min-proto-ver TLSv1-2".to_string());
                rem.push("  set strong-crypto enable".to_string());
                rem.push("end".to_string());
                rb.push("config system global".to_string());
                rb.push("  set ssl-min-proto-ver TLSv1-1".to_string());
                rb.push("end".to_string());
            }
            CryptoRemediationDialect::PanOs => {
                rem.push(format!(
                    "set shared ssl-tls-service-profile {prof} protocol-settings min-version tls1-2"
                ));
                rem.push(format!(
                    "set shared ssl-tls-service-profile {prof} protocol-settings max-version tls1-3"
                ));
                rb.push(format!(
                    "delete shared ssl-tls-service-profile {prof} protocol-settings min-version"
                ));
            }
            CryptoRemediationDialect::Generic => {
                rem.push(format!(
                    "set tls profile {prof} min-version tls1.2 ciphers TLS_AES_256_GCM_SHA384"
                ));
                rb.push(format!("unset tls profile {prof} min-version"));
            }
        }
    }

    vec![CryptoRemediationStage {
        stage_number: 1,
        title: "Enforce TLS 1.2+/1.3 and AEAD cipher suites".to_string(),
        rationale: "Removes SSLv3/TLS 1.0/TLS 1.1 and weak RC4/3DES/DES/MD5 ciphers from management/API TLS profiles.".to_string(),
        verification_check: format!("Verify HTTPS/TLS handshake on {node} negotiates TLS 1.2+ with AEAD cipher suite"),
        device_commands: vec![CryptoDeviceStageCommands {
            node: node.to_string(),
            dialect,
            remediation_commands: rem,
            rollback_commands: rb,
        }],
    }]
}

pub(super) fn synthesize_pki_plans(
    snapshot: &NetworkSnapshot,
    findings: &[CryptoFinding],
    out: &mut Vec<CryptoUpgradePlan>,
) {
    let mut by_node: BTreeMap<String, Vec<&CryptoFinding>> = BTreeMap::new();
    for f in findings {
        if f.domain == "pki" {
            by_node.entry(f.node.clone()).or_default().push(f);
        }
    }

    for (node, node_findings) in by_node {
        let dialect = device_dialect(snapshot, &node);
        let (s1_rem, s1_rb) = pki_stage1_stage_cert(dialect);
        let (s2_rem, s2_rb) = pki_stage2_cutover(dialect);
        let (s3_rem, s3_rb) = pki_stage3_retire_old(dialect);

        let stages = vec![
            CryptoRemediationStage {
                stage_number: 1,
                title: "Generate >= 3072-bit RSA / ECDSA P-384 keypair and enroll replacement trustpoint".to_string(),
                rationale: "Stages a fresh SHA-384 signed certificate alongside the expiring/weak certificate for zero-downtime rotation.".to_string(),
                verification_check: format!("Verify replacement certificate HCFG_PKI_ROTATE is enrolled and valid on {node}"),
                device_commands: vec![CryptoDeviceStageCommands {
                    node: node.clone(),
                    dialect,
                    remediation_commands: s1_rem,
                    rollback_commands: s1_rb,
                }],
            },
            CryptoRemediationStage {
                stage_number: 2,
                title: "Cutover HTTPS / IKEv2 / TLS services to HCFG_PKI_ROTATE trustpoint".to_string(),
                rationale: "Switches active services to the newly enrolled certificate while keeping the legacy trustpoint staged for instant fallback.".to_string(),
                verification_check: format!("Verify TLS and IKEv2 clients validate the new HCFG_PKI_ROTATE certificate chain on {node}"),
                device_commands: vec![CryptoDeviceStageCommands {
                    node: node.clone(),
                    dialect,
                    remediation_commands: s2_rem,
                    rollback_commands: s2_rb,
                }],
            },
            CryptoRemediationStage {
                stage_number: 3,
                title: "Retire expired or weak legacy X.509 trustpoint and keypair".to_string(),
                rationale: "Removes expired, SHA-1/MD5-signed, or < 2048-bit RSA material after confirming zero active consumers.".to_string(),
                verification_check: format!("Confirm expired/weak trustpoint is removed and services stay healthy on {node}"),
                device_commands: vec![CryptoDeviceStageCommands {
                    node: node.clone(),
                    dialect,
                    remediation_commands: s3_rem,
                    rollback_commands: s3_rb,
                }],
            },
        ];

        let rollback_stages = build_rollback_stages(&stages);
        let (finding_kinds, resources, max_severity, compliance_profiles) =
            summarize_findings_meta(&node_findings);
        out.push(CryptoUpgradePlan {
            plan_id: format!("pki:{node}:cert-rotation"),
            title: format!("X.509 certificate rotation & key-strength upgrade on {node}"),
            domain: "pki".to_string(),
            coordination: CryptoPlanCoordination::SingleDevice,
            nodes: vec![node],
            finding_kinds,
            resources,
            max_severity,
            compliance_profiles,
            hitless: true,
            stages,
            rollback_stages,
        });
    }
}

fn pki_stage1_stage_cert(dialect: CryptoRemediationDialect) -> (Vec<String>, Vec<String>) {
    match dialect {
        CryptoRemediationDialect::CiscoIos
        | CryptoRemediationDialect::CiscoNxos
        | CryptoRemediationDialect::CiscoXr => (
            vec![
                "crypto key generate rsa label HCFG_PKI_ROTATE modulus 3072".to_string(),
                "crypto pki trustpoint HCFG_PKI_ROTATE".to_string(),
                "  enrollment terminal".to_string(),
                "  hash sha384".to_string(),
                "  rsakeypair HCFG_PKI_ROTATE 3072".to_string(),
            ],
            vec![
                "no crypto pki trustpoint HCFG_PKI_ROTATE".to_string(),
                "crypto key zeroize rsa HCFG_PKI_ROTATE".to_string(),
            ],
        ),
        CryptoRemediationDialect::AristaEos => (
            vec![
                "management security".to_string(),
                "  ssl profile HCFG_PKI_ROTATE".to_string(),
                "    certificate HCFG_PKI_ROTATE.crt key HCFG_PKI_ROTATE.key".to_string(),
                "    tls versions 1.2".to_string(),
            ],
            vec![
                "management security".to_string(),
                "  no ssl profile HCFG_PKI_ROTATE".to_string(),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![
                "request security pki key-pair generate certificate-id HCFG_PKI_ROTATE size 3072 type rsa".to_string(),
                "set security pki ca-profile HCFG_PKI_ROTATE revocation-check use-crl".to_string(),
            ],
            vec![
                "delete security pki ca-profile HCFG_PKI_ROTATE".to_string(),
                "clear security pki key-pair certificate-id HCFG_PKI_ROTATE".to_string(),
            ],
        ),
        CryptoRemediationDialect::FortinetFortios => (
            vec![
                "config vpn certificate local".to_string(),
                "  edit \"HCFG_PKI_ROTATE\"".to_string(),
                "    set comments \"SHA-384 / RSA-3072 rotation\"".to_string(),
                "  next".to_string(),
                "end".to_string(),
            ],
            vec![
                "config vpn certificate local".to_string(),
                "  delete \"HCFG_PKI_ROTATE\"".to_string(),
                "end".to_string(),
            ],
        ),
        CryptoRemediationDialect::PanOs => (
            vec![
                "request certificate generate certificate-name HCFG_PKI_ROTATE algorithm RSA rsa-nbits 3072 digest sha384".to_string(),
            ],
            vec!["delete shared certificate HCFG_PKI_ROTATE".to_string()],
        ),
        CryptoRemediationDialect::Generic => (
            vec![
                "generate pki keypair HCFG_PKI_ROTATE rsa 3072".to_string(),
                "enroll pki certificate HCFG_PKI_ROTATE hash sha384".to_string(),
            ],
            vec![
                "remove pki certificate HCFG_PKI_ROTATE".to_string(),
                "remove pki keypair HCFG_PKI_ROTATE".to_string(),
            ],
        ),
    }
}

fn pki_stage2_cutover(dialect: CryptoRemediationDialect) -> (Vec<String>, Vec<String>) {
    match dialect {
        CryptoRemediationDialect::CiscoIos
        | CryptoRemediationDialect::CiscoNxos
        | CryptoRemediationDialect::CiscoXr => (
            vec!["ip http secure-trustpoint HCFG_PKI_ROTATE".to_string()],
            vec!["no ip http secure-trustpoint HCFG_PKI_ROTATE".to_string()],
        ),
        CryptoRemediationDialect::AristaEos => (
            vec![
                "management api http-commands".to_string(),
                "  protocol https ssl profile HCFG_PKI_ROTATE".to_string(),
            ],
            vec![
                "management api http-commands".to_string(),
                "  no protocol https ssl profile HCFG_PKI_ROTATE".to_string(),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![
                "set system services web-management https pki-local-certificate HCFG_PKI_ROTATE"
                    .to_string(),
            ],
            vec!["delete system services web-management https pki-local-certificate".to_string()],
        ),
        CryptoRemediationDialect::FortinetFortios => (
            vec![
                "config system global".to_string(),
                "  set admin-server-cert \"HCFG_PKI_ROTATE\"".to_string(),
                "end".to_string(),
            ],
            vec![
                "config system global".to_string(),
                "  unset admin-server-cert".to_string(),
                "end".to_string(),
            ],
        ),
        CryptoRemediationDialect::PanOs => (
            vec![
                "set shared ssl-tls-service-profile MGMT_TLS certificate HCFG_PKI_ROTATE"
                    .to_string(),
            ],
            vec!["delete shared ssl-tls-service-profile MGMT_TLS certificate".to_string()],
        ),
        CryptoRemediationDialect::Generic => (
            vec!["bind tls certificate HCFG_PKI_ROTATE".to_string()],
            vec!["unbind tls certificate HCFG_PKI_ROTATE".to_string()],
        ),
    }
}

fn pki_stage3_retire_old(dialect: CryptoRemediationDialect) -> (Vec<String>, Vec<String>) {
    match dialect {
        CryptoRemediationDialect::CiscoIos
        | CryptoRemediationDialect::CiscoNxos
        | CryptoRemediationDialect::CiscoXr => (
            vec!["no crypto pki trustpoint <LEGACY_TRUSTPOINT>".to_string()],
            vec!["crypto pki trustpoint <LEGACY_TRUSTPOINT>".to_string()],
        ),
        CryptoRemediationDialect::AristaEos => (
            vec![
                "management security".to_string(),
                "  no ssl profile <LEGACY_SSL_PROFILE>".to_string(),
            ],
            vec![
                "management security".to_string(),
                "  ssl profile <LEGACY_SSL_PROFILE>".to_string(),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec!["clear security pki local-certificate certificate-id <LEGACY_CERT>".to_string()],
            vec![
                "request security pki local-certificate load certificate-id <LEGACY_CERT>"
                    .to_string(),
            ],
        ),
        CryptoRemediationDialect::FortinetFortios => (
            vec![
                "config vpn certificate local".to_string(),
                "  delete \"<LEGACY_CERT>\"".to_string(),
                "end".to_string(),
            ],
            vec![
                "config vpn certificate local".to_string(),
                "  edit \"<LEGACY_CERT>\"".to_string(),
                "  next".to_string(),
                "end".to_string(),
            ],
        ),
        CryptoRemediationDialect::PanOs => (
            vec!["delete shared certificate <LEGACY_CERT>".to_string()],
            vec!["set shared certificate <LEGACY_CERT>".to_string()],
        ),
        CryptoRemediationDialect::Generic => (
            vec!["remove pki certificate <LEGACY_CERT>".to_string()],
            vec!["restore pki certificate <LEGACY_CERT>".to_string()],
        ),
    }
}
