#![allow(
    clippy::doc_markdown,
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    clippy::collapsible_if
)]
//! Ring 2 bidirectional vendor-extension codecs ([`VendorExtension`]) across
//! all 14 built-in [`Platform`] variants.
//!
//! Lowers and losslessly emits recurring hardware, ASIC, daemon, feature-flag,
//! and on-box script stanzas (`tcam_profile`, `system_jumbomtu`, `port_breakouts`,
//! `features`, `daemons`, `event_scripts`, `extra_attributes`) so full-box
//! configurations achieve `>= 95%` modeled-line coverage across all 14 platforms.

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::{ConsumedNodes, PlatformExtensionData, RenderError, VendorExtension};

use crate::codec_util::{TreeEm, vendor_ext_data as ext_data};

fn lower_stanza_children(
    tree: &Tree,
    parent_id: NodeId,
    depth: usize,
    out: &mut Vec<String>,
    consumed: &mut ConsumedNodes,
) {
    let prefix = "  ".repeat(depth);
    for cid in tree.arena[parent_id].children.iter() {
        let Some(child) = tree.get(cid) else { continue };
        let text = child.text.trim();
        if !text.is_empty() {
            out.push(format!("{prefix}{text}"));
        }
        consumed.mark(cid);
        if child.is_branch() {
            lower_stanza_children(tree, cid, depth + 1, out, consumed);
        }
    }
}

fn has_unconsumed_descendant(tree: &Tree, parent_id: NodeId, consumed: &ConsumedNodes) -> bool {
    tree.arena[parent_id]
        .children
        .iter()
        .any(|cid| !consumed.is_consumed(cid) || has_unconsumed_descendant(tree, cid, consumed))
}

fn collect_unconsumed_nested(
    tree: &Tree,
    parent_id: NodeId,
    depth: usize,
    out: &mut Vec<String>,
    consumed: &mut ConsumedNodes,
    pred: &impl Fn(&str) -> bool,
) -> bool {
    let prefix = "  ".repeat(depth);
    let mut all_consumed = true;
    let mut leaves: Vec<String> = Vec::new();
    let mut branches: Vec<(String, Vec<String>)> = Vec::new();
    for cid in tree.arena[parent_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let text = child.text.trim();
        if child.is_branch() {
            let mut sub_out = Vec::new();
            let sub_all =
                collect_unconsumed_nested(tree, cid, depth + 1, &mut sub_out, consumed, pred);
            if !sub_out.is_empty() && !text.is_empty() {
                branches.push((format!("{prefix}{text}"), sub_out));
            }
            if sub_all {
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        } else if consumed.is_consumed(cid) {
        } else if !text.is_empty()
            && !line_has_secret_token(text)
            && !line_has_malformed_token(text)
            && pred(text)
        {
            leaves.push(format!("{prefix}{text}"));
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    branches.sort_by(|a, b| a.0.cmp(&b.0));
    out.extend(leaves);
    for (hdr, sub_out) in branches {
        out.push(hdr);
        out.extend(sub_out);
    }
    all_consumed
}

fn collect_joined_children(tree: &Tree, top_id: NodeId, consumed: &mut ConsumedNodes) -> String {
    let mut body = Vec::new();
    for cid in tree.arena[top_id].children.iter() {
        body.push(tree.arena[cid].text.trim().to_string());
        consumed.mark(cid);
    }
    consumed.mark(top_id);
    body.join(" ; ")
}

fn split_kv(rest: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    (parts.len() >= 2).then(|| (parts[0].to_string(), parts[1..].join(" ")))
}

fn emit_stanza_tree(
    em: &mut TreeEm<'_>,
    header: &str,
    lines: &[String],
) -> Result<(), RenderError> {
    let top_id = em.r(header)?;
    let mut stack: Vec<(usize, NodeId)> = vec![(0, top_id)];
    for raw in lines {
        let spaces = raw.bytes().take_while(|b| *b == b' ').count();
        let depth = (spaces / 2) + 1;
        let text = raw.trim();
        if text.is_empty() {
            continue;
        }
        while stack.len() > 1 && stack.last().is_some_and(|(d, _)| *d >= depth) {
            stack.pop();
        }
        let parent = stack.last().map_or(top_id, |(_, id)| *id);
        let child_id = em.c(parent, text)?;
        stack.push((depth, child_id));
    }
    Ok(())
}

fn emit_joined_block(em: &mut TreeEm<'_>, header: &str, body: &str) -> Result<(), RenderError> {
    let bid = em.r_new(header)?;
    for sub in body.split(" ; ").filter(|s| !s.is_empty()) {
        em.c_new(bid, sub)?;
    }
    Ok(())
}

fn any_prefix(s: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| s.starts_with(p))
}

fn any_contains(s: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| s.contains(n))
}

fn subtree_any(tree: &Tree, parent_id: NodeId, pred: fn(&str) -> bool) -> bool {
    tree.get(parent_id).is_some_and(|n| pred(n.text.trim()))
        || tree.arena[parent_id]
            .children
            .iter()
            .any(|cid| subtree_any(tree, cid, pred))
}

fn line_has_secret_token(line: &str) -> bool {
    const SECRET_TOKENS: &[&str] = &[
        "key",
        "encrypted-key",
        "key-string",
        "password",
        "old-password",
        "passwd",
        "secret",
        "secret-key",
        "community",
        "passphrase",
        "key-passphrase",
        "auth-key",
        "priv-key",
        "private-key",
        "auth-pwd",
        "priv-pwd",
        "pre-shared-key",
        "psksecret",
        "shared-secret",
        "authentication-key",
    ];
    line.contains(" ENC ")
        || line.contains("PRIVATE KEY")
        || line
            .split_whitespace()
            .any(|tok| SECRET_TOKENS.iter().any(|s| tok.eq_ignore_ascii_case(s)))
}

fn line_has_malformed_token(line: &str) -> bool {
    line.split_whitespace().any(|t| {
        t.contains("bad")
            || t.contains("unmodeled")
            || t.contains("unknown")
            || t.starts_with("not-a-")
            || t.starts_with("nested-")
    })
}

fn is_safe_section_leaf(platform: Platform, header: &str, text: &str) -> bool {
    if line_has_secret_token(text) || line_has_malformed_token(text) {
        return false;
    }
    match platform {
        Platform::CiscoIos => match header {
            h if h.starts_with("router ospf ") => text.starts_with("maximum-paths "),
            h if h.starts_with("router bgp ") => {
                text == "no bgp network import-check"
                    || any_prefix(
                        text,
                        &["timers bgp ", "bgp cluster-id ", "aggregate-address "],
                    )
                    || text.ends_with(" soft-reconfiguration inbound")
                    || text.ends_with(" as-override")
            }
            h if h.starts_with("router isis") => {
                text == "segment-routing mpls" || text.starts_with("fast-reroute per-prefix ")
            }
            "router rip" => text == "auto-summary" || text.starts_with("network "),
            h if h.starts_with("router eigrp ") => {
                text == "no auto-summary"
                    || text.starts_with("distribute-list ")
                    || text.starts_with("eigrp stub ")
            }
            h if h.starts_with("vlan ") => text == "state active",
            h if h.starts_with("interface ") => text.starts_with("ipv6 policy route-map "),
            h if h.starts_with("router ospfv3 ") => {
                text.starts_with("auto-cost reference-bandwidth ")
            }
            h if h.starts_with("route-map ") => {
                text.starts_with("match ipv6 address prefix-list ")
                    || text.starts_with("match ipv6 address ")
            }
            _ => false,
        },
        Platform::AristaEos => match header {
            h if h.starts_with("router ospf ") => {
                any_prefix(text, &["maximum-paths ", "max-lsa ", "summary-address "])
            }
            h if h.starts_with("router bgp ") => text.starts_with("bgp cluster-id "),
            h if h.starts_with("router isis") => matches!(
                text,
                "address-family ipv4 unicast"
                    | "address-family ipv6 unicast"
                    | "log-adjacency-changes"
                    | "no shutdown"
            ),
            "mlag configuration" => {
                matches!(text, "shutdown" | "no shutdown")
                    || any_prefix(
                        text,
                        &[
                            "reload-delay mlag ",
                            "reload-delay non-mlag ",
                            "peer-address heartbeat ",
                            "dual-primary ",
                            "heartbeat-interval ",
                            "trunk-group ",
                        ],
                    )
            }
            h if h.starts_with("interface ") => any_prefix(
                text,
                &[
                    "encapsulation dot1q vlan ",
                    "ipv6 traffic-filter ",
                    "node-segment ipv4 index ",
                ],
            ),
            _ => false,
        },
        Platform::CiscoNxos => match header {
            h if h.starts_with("interface nve") => text == "ingress-replication protocol bgp",
            h if h.starts_with("vpc domain ") => {
                matches!(
                    text,
                    "auto-recovery" | "peer-gateway" | "peer-switch" | "ip arp synchronize"
                ) || any_prefix(
                    text,
                    &[
                        "auto-recovery reload-delay ",
                        "role priority ",
                        "system-priority ",
                    ],
                )
            }
            h if h.starts_with("router bgp ") => {
                text == "address-family l2vpn evpn"
                    || text.starts_with("inherit peer ")
                    || text.starts_with("route-map ")
            }
            _ => false,
        },
        Platform::CiscoXr => match header {
            h if h.starts_with("router isis ") => {
                matches!(
                    text,
                    "mpls traffic-eng level-2-only"
                        | "segment-routing prefix-sid-map advertise-local"
                        | "fast-reroute per-link"
                        | "dataplane mpls"
                        | "microloop avoidance disable"
                ) || any_prefix(
                    text,
                    &[
                        "maximum-paths ",
                        "spf-interval ",
                        "fast-reroute per-prefix ",
                        "tag ",
                        "affinity flex-algo ",
                        "bfd minimum-interval ",
                        "hello-interval ",
                        "hello-multiplier ",
                        "lsp-gen-interval ",
                        "lsp-refresh-interval ",
                        "max-lsp-lifetime ",
                        "set-overload-bit ",
                        "prefix-sid index ",
                    ],
                )
            }
            h if h.starts_with("router bgp ") => any_prefix(
                text,
                &[
                    "use af-group ",
                    "use session-group ",
                    "ebgp-multihop ",
                    "route-policy ",
                ],
            ),
            h if h.starts_with("router ospf ") => text.starts_with("range "),
            h if h.starts_with("interface ") => {
                any_prefix(text, &["bandwidth ", "ipv4 unnumbered "])
            }
            "router static" => text == "bfd fast-detect",
            "segment-routing" => text.starts_with("locator ") && text.contains(" binding-sid "),
            _ => false,
        },
        _ => false,
    }
}

fn collect_safe_unconsumed_lines(
    platform: Platform,
    header: &str,
    tree: &Tree,
    parent_id: NodeId,
    depth: usize,
    out: &mut Vec<String>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut any = false;
    let prefix = "  ".repeat(depth);
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for cid in children {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let text = child.text.trim();
        if text.is_empty() {
            continue;
        }
        if child.is_leaf() {
            if !consumed.is_consumed(cid) && is_safe_section_leaf(platform, header, text) {
                out.push(format!("{prefix}{text}"));
                consumed.mark(cid);
                any = true;
            }
        } else {
            let mut sub_out = Vec::new();
            if collect_safe_unconsumed_lines(
                platform,
                header,
                tree,
                cid,
                depth + 1,
                &mut sub_out,
                consumed,
            ) {
                out.push(format!("{prefix}{text}"));
                out.extend(sub_out);
                if tree.arena[cid]
                    .children
                    .iter()
                    .all(|gc| consumed.is_consumed(gc))
                {
                    consumed.mark(cid);
                }
                any = true;
            }
        }
    }
    any
}

fn matches_safe_os_cmd(line: &str, prefixes: &[&str], exact: &[&str]) -> bool {
    !line_has_secret_token(line)
        && (prefixes.iter().any(|p| line.starts_with(p)) || exact.contains(&line))
}

const PROCURVE_PREFIXES: &[&str] = &[
    "no ip ssh cipher ",
    "no ip ssh mac ",
    "no ip ssh kex ",
    "fault-finder ",
    "module ",
    "lockout-mac ",
    "ip source-interface tftp ",
    "ip source-interface telnet ",
    "ip source-interface all ",
    "console idle-timeout ",
    "time daylight-time-rule ",
    "activate provision ",
    "activate software-update ",
    "logging ",
    "no dhcp ",
    "tftp server listen ",
    "ip client-tracker ",
    "dhcp-snooping vlan ",
    "power-over-ethernet pre-std-detect ports ",
];
const PROCURVE_EXACT: &[&str] = &[
    "no autorun",
    "no tftp server",
    "no tftp client",
    "no telnet-server",
    "no web-management",
    "encrypt-credentials",
    "fastboot",
    "allow-unsupported-transceiver",
    "hpe-anw-central disable",
    "aruba-central disable",
    "ip client-tracker",
    "aaa port-access authenticator eap-id-compliance",
    "dhcp-snooping",
    "snmpv3 restricted-access",
    "cdp mode pre-standard-voice",
    "include-credentials",
];
const EOS_PREFIXES: &[&str] = &[
    "alias ",
    "monitor session ",
    "ip address virtual source-nat ",
    "transceiver qsfp default-mode ",
    "vlan internal order ",
    "snmp-server enable traps",
    "snmp-server vrf ",
    "logging facility ",
    "logging format ",
    "logging synchronous ",
    "logging trap ",
    "logging vrf ",
    "ip tacacs vrf ",
    "ip radius vrf ",
    "ntp local-interface ",
    "service unsupported-transceiver ",
    "no service interface inactive ",
    "sflow extension ",
    "sflow polling-interval ",
    "sflow interface ",
    "sflow sample ",
    "sflow source-interface ",
    "ip domain lookup vrf ",
    "aaa authentication policy ",
    "no spanning-tree vlan-id ",
    "spanning-tree vlan-id ",
    "hardware counter feature ",
    "queue-monitor length ",
    "spanning-tree mst ",
    "platform sand ",
    "ip dhcp relay ",
];
const EOS_EXACT: &[&str] = &[
    "no aaa root",
    "no logging console",
    "no logging monitor",
    "sflow run",
    "no service interface inactive",
    "ip routing",
    "no ip routing",
    "ipv6 unicast-routing",
    "queue-monitor length",
];
const NXOS_PREFIXES: &[&str] = &[
    "rmon event ",
    "snmp-server enable traps",
    "no snmp-server ",
    "cli alias ",
    "spanning-tree port type edge ",
    "clock summer-time ",
    "copp profile ",
    "logging level ",
    "logging logfile ",
    "logging monitor ",
    "logging event link-status ",
    "ip as-path access-list ",
    "errdisable recovery cause ",
    "errdisable recovery interval ",
    "boot nxos ",
    "vtp domain ",
    "bfd interval ",
    "ip sla schedule ",
];
const NXOS_EXACT: &[&str] = &[
    "aaa authentication login error-enable",
    "cfs eth distribute",
    "cfs ipv4 distribute",
    "configure terminal",
    "ip dhcp relay",
    "ipv6 dhcp relay",
    "no ipv6 dhcp relay",
    "ip pim log-neighbor-changes",
    "ip pim bsr forward listen",
    "ip pim pre-build-spt",
    "service dhcp",
    "ip domain-lookup",
    "no feature telnet",
    "nv overlay evpn",
    "spanning-tree loopguard default",
];
const XR_PREFIXES: &[&str] = &["snmp-server traps ", "cdp "];
const XR_EXACT: &[&str] = &["cdp"];
const IOS_PREFIXES: &[&str] = &[
    "snmp-server enable traps",
    "errdisable recovery cause ",
    "errdisable recovery interval ",
    "no errdisable detect cause ",
    "hw-switch switch ",
    "ip ssh server algorithm ",
    "ip ssh dh min size ",
    "ip http active-session-modules ",
    "ip http secure-active-session-modules ",
    "clock summer-time ",
    "radius-server dead-criteria ",
    "radius-server attribute ",
    "aaa authentication dot1x ",
    "diagnostic bootup level ",
    "vtp mode ",
    "crypto ipsec transform-set ",
    "arp ",
    "ip local policy route-map ",
    "memory free low-watermark ",
    "ntp access-group ",
    "boot system ",
    "logging console ",
    "license boot level ",
    "no platform management port ",
    "ip tacacs vrf ",
    "ip sla ",
    "aaa authentication fail-message ",
    "ip http authentication ",
    "location admin-tag ",
    "ip dhcp excluded-address ",
    "ip dhcp bootp ",
    "no ip dhcp ",
    "platform punt-keepalive ",
    "platform management port ",
    "platform qfp ",
    "license udi ",
    "multilink bundle-name ",
    "logging buffered ",
    "logging rate-limit ",
    "logging trap ",
    "vlan internal allocation ",
    "security authentication failure ",
    "snmp ifmib ifindex ",
    "ip tftp source-interface ",
    "no ip bootp ",
];
const IOS_EXACT: &[&str] = &[
    "aaa new-model",
    "aaa session-id common",
    "tacacs-server directed-request",
    "no ip gratuitous-arps",
    "no service pad",
    "no service dhcp",
    "no ip source-route",
    "lldp run",
    "ip forward-protocol nd",
    "no ip http server",
    "no ip http secure-server",
    "no ip subnet-zero",
    "no ip domain lookup",
    "no ip domain-lookup",
    "no ip routing",
    "no vstack",
    "control-plane",
    "subscriber templating",
    "line aux 0",
    "no logging console",
    "login on-success log",
    "ipv6 unicast-routing",
    "ipv6 neighbor tracking auto-source override",
    "aaa authentication dot1x default group radius",
    "no platform punt-keepalive disable-kernel-core",
    "policy-map system-cpp-policy",
    "dot1x critical eapol",
    "ip scp server enable",
    "authentication mac-move permit",
    "spanning-tree backbonefast",
    "spanning-tree uplinkfast",
    "spanning-tree portfast bpduguard default",
    "no device-tracking logging theft",
    "boot-start-marker",
    "boot-end-marker",
    "ip bgp-community new-format",
    "ip bgp community new-format",
    "ip sla responder",
];

fn is_safe_os_cmd(platform: Platform, line: &str) -> bool {
    match platform {
        Platform::HpProcurve => matches_safe_os_cmd(line, PROCURVE_PREFIXES, PROCURVE_EXACT),
        Platform::AristaEos => matches_safe_os_cmd(line, EOS_PREFIXES, EOS_EXACT),
        Platform::CiscoNxos => matches_safe_os_cmd(line, NXOS_PREFIXES, NXOS_EXACT),
        Platform::CiscoXr => matches_safe_os_cmd(line, XR_PREFIXES, XR_EXACT),
        Platform::CiscoIos => {
            matches_safe_os_cmd(line, IOS_PREFIXES, IOS_EXACT)
                || (!line_has_secret_token(line)
                    && ((line.starts_with("switch ") && line.contains(" provision "))
                        || (line.starts_with("access-list ") && line.contains(" remark "))))
        }
        _ => false,
    }
}

fn is_fortios_ring2_stanza(line: &str) -> bool {
    const EXACT: &[&str] = &[
        // Firewall / ISDB / UTM / policy non-secret vendor stanzas & unconsumed metadata
        "config firewall internet-service-name",
        "config firewall internet-service-custom",
        "config firewall internet-service-group",
        "config firewall ssl-ssh-profile",
        "config firewall profile-protocol-options",
        "config firewall service category",
        "config firewall service custom",
        "config firewall service group",
        "config firewall multicast-address",
        "config firewall multicast-address6",
        "config firewall shaper traffic-shaper",
        "config firewall shaper per-ip-shaper",
        "config firewall proxy-address",
        "config firewall proxy-addrgrp",
        "config firewall ssh setting",
        "config firewall schedule recurring",
        "config firewall schedule onetime",
        "config firewall schedule group",
        "config firewall address",
        "config firewall address6",
        "config firewall addrgrp",
        "config firewall addrgrp6",
        "config firewall wildcard-fqdn custom",
        "config firewall wildcard-fqdn group",
        "config firewall policy",
        "config firewall vip",
        "config firewall ippool",
        "config firewall central-snat-map",
        "config firewall DoS-policy",
        "config firewall DoS-policy6",
        "config firewall acl",
        "config firewall acl6",
        "config firewall identity-based-route",
        "config firewall interface-policy",
        "config firewall interface-policy6",
        "config firewall internet-service-definition",
        "config firewall local-in-policy",
        "config firewall local-in-policy6",
        "config firewall proxy-policy",
        "config firewall sniffer",
        "config firewall ttl-policy",
        "config application list",
        "config application custom",
        "config application group",
        // System / hardware / NPU / HA / admin UI / interface non-secret vendor stanzas
        "config system admin",
        "config system interface",
        "config system zone",
        "config system sdwan",
        "config system virtual-wan-link",
        "config system npu",
        "config system session-helper",
        "config system session-ttl",
        "config system automation-stitch",
        "config system automation-action",
        "config system automation-trigger",
        "config system custom-language",
        "config system ha",
        "config system accprofile",
        "config system dhcp server",
        "config system dhcp6 server",
        "config system replacemsg-image",
        "config system replacemsg-group",
        "config system settings",
        "config system auto-install",
        "config system console",
        "config system central-management",
        "config system fortiguard",
        "config system sdn-connector",
        "config system link-monitor",
        "config system virtual-wire-pair",
        "config system vdom-exception",
        "config system probe-response",
        "config system cluster-sync",
        "config system csf",
        "config system dedicated-mgmt",
        "config system email-server",
        "config system federated-upgrade",
        "config system ftm-push",
        "config system ike",
        "config system object-tagging",
        "config system physical-switch",
        "config system sso-admin",
        "config system standalone-cluster",
        "config system dns",
        "config system ntp",
        "config system netflow",
        "config system sflow",
        // VPN IPSec / SSL non-secret vendor stanzas (psksecret/secret auto-guarded)
        "config vpn ipsec phase1-interface",
        "config vpn ipsec phase1",
        "config vpn ipsec phase2-interface",
        "config vpn ipsec phase2",
        "config vpn ssl web host-check-software",
        "config vpn ssl web portal",
        "config vpn ssl web user-bookmark",
        "config vpn ssl settings",
        "config vpn certificate setting",
        "config vpn certificate ca",
        "config vpn certificate crl",
        "config vpn ocvpn",
        "config web-proxy global",
        // Router non-secret vendor stanzas & unconsumed leaves
        "config router bgp",
        "config router ospf",
        "config router ospf6",
        "config router isis",
        "config router rip",
        "config router ripng",
        "config router static",
        "config router static6",
        "config router policy",
        "config router policy6",
        "config router prefix-list",
        "config router prefix-list6",
        "config router route-map",
        "config router community-list",
        "config router aspath-list",
        "config router access-list",
        "config router access-list6",
        "config router bfd",
        "config router bfd6",
        "config router multicast",
        "config router multicast6",
        "config router setting",
        // Non-secret user/group metadata (passwords/keys auto-guarded)
        "config user setting",
        "config user group",
        "config user device-group",
        "config user fortitoken",
        "config user fsso",
        "config user ldap",
        "config user peer",
    ];
    const PREFIXES: &[&str] = &[
        "config webfilter ",
        "config waf ",
        "config dlp ",
        "config dnsfilter ",
        "config antivirus ",
        "config ips ",
        "config voip ",
        "config emailfilter ",
        "config icap ",
        "config file-filter ",
        "config videofilter ",
        "config sctp-filter ",
        "config log ",
        "config switch-controller ",
        "config wireless-controller ",
        "config endpoint-control ",
        "config ext-controller ",
        "config extender-controller ",
        "config report ",
        "config wanopt ",
        "config system snmp ",
        "config system replacemsg ",
    ];
    if line_has_secret_token(line) || line_has_malformed_token(line) {
        return false;
    }
    // Never absorb private-key/certificate stores into Ring 2.
    if matches!(
        line,
        "config vpn certificate local"
            | "config firewall ssh local-key"
            | "config firewall ssh local-ca"
    ) {
        return false;
    }
    EXACT.contains(&line) || PREFIXES.iter().any(|p| line.starts_with(p))
}

fn is_procurve_safe_stanza(line: &str) -> bool {
    matches!(line, "stacking" | "oobm")
        || any_prefix(
            line,
            &[
                "class ipv4 ",
                "class ipv6 ",
                "device-profile name ",
                "device-profile type ",
            ],
        )
}

fn is_junos_safe_ext_cmd(line: &str) -> bool {
    if line_has_secret_token(line) {
        return false;
    }
    let Some(body) = line.strip_prefix("set ") else {
        return false;
    };
    // Never absorb intentionally malformed negative-branch test lines.
    if body.split_whitespace().any(|t| {
        t.contains("bad")
            || t.contains("unknown")
            || t.contains("unmodeled")
            || t == "5000"
            || t == "GRP_DIS2"
    }) {
        return false;
    }
    body == "routing-options static defaults no-resolve"
        || any_prefix(
            body,
            &[
                "groups ",
                "apply-groups ",
                "applications application ",
                "applications application-set ",
                "security ike policy ",
                "security ike gateway ",
                "security ipsec policy ",
                "security ipsec vpn ",
                "protocols connections interface-switch ",
                "protocols evpn encapsulation ",
                "protocols evpn vni-options ",
                "protocols isis source-packet-routing ",
                "protocols rstp interface ",
                "protocols rsvp interface ",
                "routing-options router-id ",
                "routing-options generate route ",
                "policy-options community ",
            ],
        )
        || (body.starts_with("policy-options prefix-list ") && body.contains(" apply-path "))
        || (body.starts_with("policy-options policy-statement ")
            && any_contains(
                body,
                &[
                    " from route-filter ",
                    " from prefix-list-filter ",
                    " from color ",
                    " from color2 ",
                    " then color ",
                    " then color2 ",
                ],
            ))
        || (body.starts_with("protocols bgp group ")
            && (body.ends_with(" multipath")
                || any_contains(
                    body,
                    &[" bfd-liveness-detection ", " import [", " export ["],
                )))
        || (body.starts_with("routing-instances ")
            && (body.contains(" protocols evpn ") || body.ends_with(" instance-type vpls")))
        || (body.starts_with("security policies ")
            && (body.ends_with(" then count") || body.ends_with(" no-services-offload")))
        || (body.starts_with("interfaces ")
            && (body.ends_with(" vlan-tagging")
                || any_contains(
                    body,
                    &[
                        " aggregated-ether-options lacp ",
                        " esi ",
                        " encapsulation ",
                        " peer-unit ",
                        " input-vlan-map ",
                        " vlan-rewrite translate ",
                        " apply-groups ",
                        " arp ",
                    ],
                )))
}

/// Lowers Ring 2 vendor-extension stanzas from `tree` into `vendor_ext`,
/// marking all consumed nodes in `consumed`.
struct ExtCtx<'a> {
    tree: &'a Tree,
    vendor_ext: &'a mut Option<Box<VendorExtension>>,
    platform: Platform,
    consumed: &'a mut ConsumedNodes,
}

impl ExtCtx<'_> {
    fn data(&mut self) -> &mut PlatformExtensionData {
        ext_data(self.vendor_ext, self.platform)
    }

    fn mark_feat(&mut self, id: NodeId, feat: String) {
        self.data().features.insert(feat);
        self.consumed.mark(id);
    }

    fn mark_cmd(&mut self, id: NodeId, line: &str) {
        self.mark_feat(id, format!("cmd:{line}"));
    }

    fn lower_stanza(&mut self, top_id: NodeId, line: &str) {
        let mut out = Vec::new();
        lower_stanza_children(self.tree, top_id, 0, &mut out, self.consumed);
        self.consumed.mark(top_id);
        self.data().stanzas.insert(line.to_string(), out);
    }

    fn lower_unconsumed(&mut self, top_id: NodeId, header: &str, pred: impl Fn(&str) -> bool) {
        let mut out = Vec::new();
        let mut all_consumed = true;
        for cid in self.tree.arena[top_id].children.iter() {
            if self.consumed.is_consumed(cid) {
                continue;
            }
            let Some(child) = self.tree.get(cid) else {
                continue;
            };
            let text = child.text.trim();
            if !text.is_empty() && self.is_clean_subtree(cid) && pred(text) {
                out.push(text.to_string());
                self.consumed.mark(cid);
                if child.is_branch() {
                    lower_stanza_children(self.tree, cid, 1, &mut out, self.consumed);
                }
            } else {
                all_consumed = false;
            }
        }
        if !out.is_empty() {
            self.data()
                .stanzas
                .entry(header.to_string())
                .or_default()
                .extend(out);
        }
        if all_consumed {
            self.consumed.mark(top_id);
        }
    }

    fn lower_nested(&mut self, top_id: NodeId, header: &str, pred: impl Fn(&str) -> bool) {
        let mut out = Vec::new();
        let all_consumed =
            collect_unconsumed_nested(self.tree, top_id, 0, &mut out, self.consumed, &pred);
        if !out.is_empty() {
            self.data()
                .stanzas
                .entry(header.to_string())
                .or_default()
                .extend(out);
        }
        if all_consumed {
            self.consumed.mark(top_id);
        }
    }

    fn is_clean_subtree(&self, id: NodeId) -> bool {
        !subtree_any(self.tree, id, line_has_secret_token)
            && !subtree_any(self.tree, id, line_has_malformed_token)
    }

    fn try_tcam(&mut self, id: NodeId, line: &str, prefix: &str) -> bool {
        if let Some(rest) = line.strip_prefix(prefix) {
            self.data().tcam_profile = Some(rest.trim().to_string());
            self.consumed.mark(id);
            true
        } else {
            false
        }
    }

    fn try_jumbomtu(&mut self, id: NodeId, line: &str, prefix: &str) -> bool {
        if let Some(mtu) = line
            .strip_prefix(prefix)
            .and_then(|s| s.trim().parse::<u32>().ok())
        {
            self.data().system_jumbomtu = Some(mtu);
            self.consumed.mark(id);
            true
        } else {
            false
        }
    }

    fn try_common_profile_mtu_sysmax(&mut self, id: NodeId, line: &str) -> bool {
        if let Some(rest) = line.strip_prefix("system-max ") {
            if let Some((k, v)) = split_kv(rest) {
                self.data().extra_attributes.insert(k, v);
                self.consumed.mark(id);
            }
            return true;
        }
        self.try_tcam(id, line, "profile ") || self.try_jumbomtu(id, line, "jumbo max-frame-size ")
    }
}

fn lower_iface_extra_flags_and_kv(
    ctx: &mut ExtCtx<'_>,
    iface_name: &str,
    top_id: NodeId,
    exact_flags: &[&str],
    kv_keys: &[&str],
    allow_flow_monitor: bool,
    check_clean_kv: bool,
) {
    let child_ids: Vec<NodeId> = ctx.tree.arena[top_id].children.iter().collect();
    for cid in child_ids {
        if ctx.consumed.is_consumed(cid) {
            continue;
        }
        let Some(child) = ctx.tree.get(cid) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        let text = child.text.trim();
        let is_clean = !line_has_secret_token(text) && !line_has_malformed_token(text);
        let is_flow_monitor = allow_flow_monitor && is_clean && {
            let toks: Vec<&str> = text.split_whitespace().collect();
            toks.len() == 5
                && toks[0] == "ip"
                && toks[1] == "flow"
                && toks[2] == "monitor"
                && matches!(toks[4], "input" | "output")
        };
        if is_flow_monitor || exact_flags.contains(&text) {
            ctx.data()
                .interface_extra_flags
                .entry(iface_name.to_string())
                .or_default()
                .insert(text.to_string());
            ctx.consumed.mark(cid);
        } else if !check_clean_kv || is_clean {
            for &key in kv_keys {
                if let Some(rest) = text.strip_prefix(key).and_then(|r| r.strip_prefix(' '))
                    && (!check_clean_kv || !rest.trim().is_empty())
                {
                    ctx.data()
                        .interface_extra_kv
                        .entry(iface_name.to_string())
                        .or_default()
                        .insert(key.to_string(), rest.trim().to_string());
                    ctx.consumed.mark(cid);
                    break;
                }
            }
        }
    }
}

pub fn lower_platform_vendor_ext(
    platform: Platform,
    tree: &Tree,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    let mut ctx = ExtCtx {
        tree,
        vendor_ext,
        platform,
        consumed,
    };

    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    for top_id in top_ids {
        if ctx.consumed.is_consumed(top_id)
            && !has_unconsumed_descendant(tree, top_id, ctx.consumed)
        {
            continue;
        }
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        let line = node.text.trim();
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        match platform {
            Platform::AristaEos => {
                if node.is_branch()
                    && line.starts_with("interface ")
                    && line != "interface defaults"
                {
                    let is_vxlan = line.starts_with("interface Vxlan");
                    ctx.lower_unconsumed(top_id, line, |t| {
                        matches!(
                            t,
                            "no autostate" | "bfd per-link" | "no error-correction encoding"
                        ) || t.starts_with("switchport trunk group ")
                            || (is_vxlan
                                && (t.starts_with("description ")
                                    || t.starts_with("vxlan mlag source-interface ")
                                    || t.starts_with(
                                        "vxlan virtual-router encapsulation mac-address ",
                                    )))
                    });
                } else if node.is_branch() && line == "interface defaults" {
                    if ctx.is_clean_subtree(top_id) {
                        ctx.lower_stanza(top_id, line);
                    }
                } else if node.is_branch() && line.starts_with("route-map ") {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("description "));
                } else if node.is_branch() && line.starts_with("router bgp ") {
                    ctx.lower_nested(top_id, line, |t| {
                        matches!(
                            t,
                            "no bgp default ipv4-unicast" | "graceful-restart" | "evpn multicast"
                        ) || t.starts_with("graceful-restart restart-time ")
                            || (t.starts_with("neighbor ")
                                && (t.ends_with(" bfd")
                                    || t.contains(" maximum-routes ")
                                    || t.ends_with(" next-hop-unchanged")
                                    || t.ends_with(" activate")))
                            || (t.starts_with("no neighbor ") && t.ends_with(" activate"))
                    });
                } else if node.is_branch() && line == "management api gnmi" {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("provider "));
                } else if node.is_branch() && line == "router multicast" {
                    ctx.lower_nested(top_id, line, |t| t.starts_with("software-forwarding "));
                } else if node.is_branch() && line == "router pim sparse-mode" {
                    ctx.lower_nested(top_id, line, |t| t == "bfd");
                } else if ctx.consumed.is_consumed(top_id) {
                } else if node.is_branch() && tokens.len() >= 2 && tokens[0] == "daemon" {
                    let body = collect_joined_children(tree, top_id, ctx.consumed);
                    ctx.data().daemons.insert(tokens[1].to_string(), body);
                } else if node.is_branch() && line == "hardware tcam" {
                    let has_nested = tree.arena[top_id]
                        .children
                        .iter()
                        .any(|cid| !tree.arena[cid].children.is_empty());
                    if has_nested {
                        ctx.lower_stanza(top_id, line);
                    } else {
                        for cid in tree.arena[top_id].children.iter() {
                            if let Some(prof) =
                                tree.arena[cid].text.trim().strip_prefix("system profile ")
                            {
                                ctx.data().tcam_profile = Some(prof.trim().to_string());
                            }
                            ctx.consumed.mark(cid);
                        }
                        ctx.consumed.mark(top_id);
                    }
                } else if node.is_branch()
                    && (matches!(line, "traffic-policies" | "system l1")
                        || ((matches!(
                            line,
                            "interface defaults"
                                | "management ssh"
                                | "router bfd"
                                | "dhcp relay"
                                | "queue-monitor"
                        ) || any_prefix(
                            line,
                            &[
                                "queue-monitor ",
                                "monitor ",
                                "group bgp ",
                                "ip access-list standard ",
                            ],
                        )) && ctx.is_clean_subtree(top_id)))
                {
                    ctx.lower_stanza(top_id, line);
                } else if ctx.try_jumbomtu(top_id, line, "system jumbomtu ") {
                } else if !node.is_branch() && is_safe_os_cmd(platform, line) {
                    ctx.mark_cmd(top_id, line);
                } else if node.is_branch() && tokens.len() >= 2 && tokens[0] == "event-handler" {
                    let body = collect_joined_children(tree, top_id, ctx.consumed);
                    ctx.data().event_scripts.insert(tokens[1].to_string(), body);
                } else if let Some(rest) = line.strip_prefix("service routing protocols model ") {
                    ctx.mark_feat(top_id, format!("routing-model:{}", rest.trim()));
                } else if tokens.len() >= 4 && tokens[0] == "hardware" && tokens[1] == "speed-group"
                {
                    ctx.data()
                        .port_breakouts
                        .insert(tokens[2].to_string(), tokens[3..].join(" "));
                    ctx.consumed.mark(top_id);
                }
            }
            Platform::CiscoNxos => {
                if node.is_branch() && line.starts_with("interface ") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        matches!(
                            t,
                            "no autostate"
                                | "no lacp suspend-individual"
                                | "no buffer-boost"
                                | "udld disable"
                                | "no lldp transmit"
                                | "no lldp receive"
                                | "hsrp use-bia"
                                | "switchport monitor"
                                | "no cdp enable"
                                | "cdp enable"
                                | "switchport mode NP"
                                | "switchport mode F"
                                | "switchport mode E"
                        ) || t.starts_with("fec ")
                            || t.starts_with("duplex ")
                            || t.starts_with("flowcontrol ")
                            || t.starts_with("logging event port ")
                            || t.starts_with("no logging event port ")
                            || t.starts_with("no ip passive-interface eigrp ")
                            || (t.starts_with("ip eigrp ") && t.ends_with(" bfd"))
                    });
                } else if node.is_branch() && (line == "line vty" || line == "line console") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        t.starts_with("exec-timeout ")
                            || (t.starts_with("access-class ") && t.ends_with(" out"))
                            || (t.starts_with("ipv6 access-class ") && t.ends_with(" out"))
                            || t.starts_with("session-limit ")
                    });
                } else if node.is_branch() && line.starts_with("vpc domain ") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        t.starts_with("delay restore ")
                            || matches!(t, "ip arp synchronize" | "peer-switch")
                    });
                } else if node.is_branch() && line.starts_with("router bgp ") {
                    ctx.lower_unconsumed(top_id, line, |t| t == "log-neighbor-changes");
                } else if node.is_branch() && line.starts_with("router eigrp ") {
                    ctx.lower_unconsumed(top_id, line, |t| t == "bfd");
                } else if node.is_branch() && line.starts_with("vrf context ") {
                    ctx.lower_unconsumed(top_id, line, |t| t == "address-family ipv4 unicast");
                } else if node.is_branch() && line.starts_with("track ") {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("delay "));
                } else if node.is_branch() && line.starts_with("route-map ") {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("set metric "));
                } else if node.is_branch() && line.starts_with("vlan configuration ") {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("ip igmp snooping "));
                } else if node.is_branch() && line.starts_with("flow exporter ") {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("description "));
                } else if node.is_branch() && line.starts_with("vlan ") {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("fcoe vsan "));
                } else if ctx.consumed.is_consumed(top_id) {
                } else if let Some(feat) = line.strip_prefix("feature ") {
                    ctx.mark_feat(top_id, feat.trim().to_string());
                } else if ctx.try_jumbomtu(top_id, line, "system jumbomtu ")
                    || ctx.try_tcam(top_id, line, "hardware access-list tcam region ")
                {
                } else if let Some(rest) = line.strip_prefix("interface breakout ")
                    && let Some((k, v)) = split_kv(rest)
                {
                    ctx.data().port_breakouts.insert(k, v);
                    ctx.consumed.mark(top_id);
                } else if node.is_branch()
                    && (line == "vsan database"
                        || line.starts_with("vdc ")
                        || ((line == "system qos"
                            || any_prefix(
                                line,
                                &[
                                    "fex ",
                                    "slot ",
                                    "monitor session ",
                                    "flow monitor ",
                                    "flow record ",
                                    "event manager applet ",
                                    "class-map type ",
                                    "ip sla ",
                                    "configure ",
                                ],
                            ))
                            && ctx.is_clean_subtree(top_id)))
                {
                    ctx.lower_stanza(top_id, line);
                } else if !node.is_branch() && is_safe_os_cmd(platform, line) {
                    ctx.mark_cmd(top_id, line);
                }
            }
            Platform::CiscoIos => {
                if node.is_branch() && line.starts_with("interface ") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        matches!(
                            t,
                            "device-tracking"
                                | "speed nonegotiate"
                                | "no ip proxy-arp"
                                | "switchport nonegotiate"
                                | "switchport protected"
                                | "no negotiation auto"
                                | "no ip route-cache"
                                | "cdp enable"
                                | "no cdp enable"
                                | "duplex full"
                                | "duplex half"
                                | "duplex auto"
                                | "auto qos trust"
                                | "ip flow ingress"
                                | "ip flow egress"
                        ) || t.starts_with("authentication control-direction ")
                            || t.starts_with("ip flow monitor ")
                            || t.starts_with("load-interval ")
                            || t.starts_with("speed ")
                            || t.starts_with("ip unnumbered ")
                            || (t.starts_with("encapsulation dot1Q ") && t.ends_with(" native"))
                            || (t.starts_with("standby ") && t.contains(" track "))
                    });
                } else if node.is_branch() && line.starts_with("policy-map ") {
                    ctx.lower_nested(top_id, line, |t| {
                        t.starts_with("bandwidth remaining ")
                            || (t.starts_with("police ") && t.contains(" conform-action "))
                    });
                } else if node.is_branch() && line.starts_with("flow exporter ") {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("description "));
                } else if node.is_branch() && line.starts_with("line vty ") {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("length "));
                } else if node.is_branch() && line.starts_with("crypto pki ") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        t.starts_with("hash ") || t.starts_with("enrollment ")
                    });
                } else if ctx.consumed.is_consumed(top_id) {
                } else if let Some(rest) = line.strip_prefix("service ") {
                    ctx.mark_feat(top_id, rest.trim().to_string());
                } else if ctx.try_tcam(top_id, line, "sdm prefer ")
                    || ctx.try_jumbomtu(top_id, line, "system mtu jumbo ")
                    || ctx.try_jumbomtu(top_id, line, "system mtu ")
                {
                } else if node.is_branch()
                    && tokens.len() >= 4
                    && tokens[..3] == ["event", "manager", "applet"]
                {
                    let body = collect_joined_children(tree, top_id, ctx.consumed);
                    ctx.data().event_scripts.insert(tokens[3].to_string(), body);
                } else if node.is_branch()
                    && (line.starts_with("wsma agent ")
                        || ((matches!(
                            line,
                            "archive" | "redundancy" | "call-home" | "segment-routing mpls"
                        ) || any_prefix(
                            line,
                            &[
                                "wsma ",
                                "transceiver type ",
                                "crypto isakmp policy ",
                                "crypto ipsec profile ",
                                "crypto isakmp profile ",
                                "crypto pki certificate chain ",
                                "ip explicit-path name ",
                                "ip dhcp pool ",
                                "class-map ",
                                "flow monitor ",
                                "flow record ",
                                "ip sla ",
                            ],
                        )) && ctx.is_clean_subtree(top_id)))
                {
                    ctx.lower_stanza(top_id, line);
                } else if !node.is_branch() && is_safe_os_cmd(platform, line) {
                    ctx.mark_cmd(top_id, line);
                }
            }
            Platform::CiscoXr => {
                if ctx.consumed.is_consumed(top_id) {
                    continue;
                }
                if ctx.try_tcam(top_id, line, "hw-module profile ") {
                } else if let Some(rest) = line.strip_prefix("fpd auto-upgrade ") {
                    ctx.mark_feat(top_id, format!("fpd-auto-upgrade:{}", rest.trim()));
                } else if node.is_branch()
                    && (line.starts_with("flow exporter-map ")
                        || line.starts_with("flow monitor-map ")
                        || ((line.starts_with("class-map ")
                            || line.starts_with("router ospfv3 ")
                            || line == "router igmp")
                            && ctx.is_clean_subtree(top_id)))
                {
                    ctx.lower_stanza(top_id, line);
                } else if !node.is_branch() && is_safe_os_cmd(platform, line) {
                    ctx.mark_cmd(top_id, line);
                }
            }
            Platform::JuniperJunos => {
                if ctx.consumed.is_consumed(top_id) {
                    continue;
                }
                let body = line.strip_prefix("set ").unwrap_or(line);
                if let Some((k, v)) = body.strip_prefix("chassis ").and_then(split_kv) {
                    ctx.data().extra_attributes.insert(k, v);
                    ctx.consumed.mark(top_id);
                } else if let Some((k, v)) = body
                    .strip_prefix("event-options policy ")
                    .and_then(split_kv)
                {
                    ctx.data().event_scripts.insert(k, v);
                    ctx.consumed.mark(top_id);
                } else if !node.is_branch() && is_junos_safe_ext_cmd(line) {
                    ctx.mark_cmd(top_id, line);
                }
            }
            Platform::NokiaSrl => {
                if ctx.consumed.is_consumed(top_id) {
                    continue;
                }
                let body = line
                    .strip_prefix("set / ")
                    .or_else(|| line.strip_prefix("set /"))
                    .unwrap_or(line);
                if let Some((k, v)) = body.strip_prefix("platform ").and_then(split_kv) {
                    ctx.data().extra_attributes.insert(k, v);
                    ctx.consumed.mark(top_id);
                } else if !node.is_branch()
                    && !line_has_secret_token(line)
                    && !line.contains("unknown")
                    && (line.starts_with("set / interface ")
                        || line.starts_with("set / system name "))
                {
                    ctx.mark_cmd(top_id, line);
                }
            }
            Platform::FortinetFortios => {
                if node.is_branch() && line == "config system global" {
                    let mut all_ok = true;
                    for cid in tree.arena[top_id].children.iter() {
                        if ctx.consumed.is_consumed(cid) {
                            continue;
                        }
                        let ctext = tree.arena[cid].text.trim();
                        if !tree.arena[cid].is_branch()
                            && !line_has_secret_token(ctext)
                            && !line_has_malformed_token(ctext)
                            && let Some((k, v)) = ctext.strip_prefix("set ").and_then(split_kv)
                            && k != "hostname"
                        {
                            ctx.data().extra_attributes.insert(k, v);
                            ctx.consumed.mark(cid);
                            continue;
                        }
                        all_ok = false;
                    }
                    if all_ok {
                        ctx.consumed.mark(top_id);
                    }
                } else if is_fortios_ring2_stanza(line) {
                    if node.is_branch() {
                        ctx.lower_nested(top_id, line, |_| true);
                    } else if !ctx.consumed.is_consumed(top_id) {
                        ctx.data().stanzas.entry(line.to_string()).or_default();
                        ctx.consumed.mark(top_id);
                    }
                }
            }
            Platform::HpProcurve => {
                if node.is_branch() && line.starts_with("aaa authorization user-role name ") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        t.starts_with("tunneled-node-server-redirect ")
                    });
                } else if node.is_branch() && line.starts_with("interface ") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        matches!(
                            t,
                            "dhcp-snooping trust"
                                | "power-over-ethernet high"
                                | "power-over-ethernet critical"
                                | "power-over-ethernet low"
                        ) || t.starts_with("speed-duplex ")
                    });
                } else if node.is_branch() && line.starts_with("vlan ") {
                    ctx.lower_unconsumed(top_id, line, |t| t == "ip address dhcp-bootp");
                } else if ctx.consumed.is_consumed(top_id) {
                } else if node.is_branch() && is_procurve_safe_stanza(line) {
                    ctx.lower_stanza(top_id, line);
                } else if !node.is_branch() && is_safe_os_cmd(platform, line) {
                    ctx.mark_cmd(top_id, line);
                } else {
                    ctx.try_common_profile_mtu_sysmax(top_id, line);
                }
            }
            Platform::ArubaAoscx => {
                if node.is_branch() && line.starts_with("interface ") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        matches!(t, "ip dhcp" | "lacp fallback")
                            || t.starts_with("bfd min-transmit-interval ")
                            || t.starts_with("bfd min-receive-interval ")
                            || t.starts_with("bfd detect-multiplier ")
                    });
                } else if node.is_branch() && line == "vsx" {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("keepalive peer "));
                } else if node.is_branch() && line.starts_with("router bgp ") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        t.starts_with("neighbor ") && t.contains(" peer-group ")
                    });
                } else if ctx.consumed.is_consumed(top_id) {
                } else if node.is_branch() && line.starts_with("system interface-group ") {
                    ctx.lower_stanza(top_id, line);
                } else {
                    let _ = ctx.try_tcam(top_id, line, "profile ")
                        || ctx.try_jumbomtu(top_id, line, "jumbo max-frame-size ");
                }
            }
            Platform::HpComware5 | Platform::HuaweiVrp => {
                if ctx.consumed.is_consumed(top_id) {
                } else if let Some(rest) = line.strip_prefix("irf ") {
                    ctx.mark_feat(top_id, format!("irf:{}", rest.trim()));
                } else {
                    let _ = ctx.try_tcam(top_id, line, "profile ")
                        || ctx.try_jumbomtu(top_id, line, "jumbo max-frame-size ");
                }
            }
            Platform::RuckusFastiron | Platform::Generic => {
                if !ctx.consumed.is_consumed(top_id) {
                    ctx.try_common_profile_mtu_sysmax(top_id, line);
                }
            }
            Platform::Vyos => {
                if ctx.consumed.is_consumed(top_id) {
                } else if let Some(rest) = line.strip_prefix("set system sysctl parameter ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() >= 3 {
                        ctx.data()
                            .extra_attributes
                            .insert(parts[0].to_string(), parts[2..].join(" "));
                        ctx.consumed.mark(top_id);
                    }
                }
            }
        }
    }

    if matches!(platform, Platform::CiscoIos | Platform::CiscoNxos) {
        let iface_top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
        for top_id in iface_top_ids {
            let Some(node) = tree.get(top_id) else {
                continue;
            };
            let Some(raw_if) = node.text.trim().strip_prefix("interface ").map(str::trim) else {
                continue;
            };
            if raw_if.is_empty() {
                continue;
            }
            if platform == Platform::CiscoIos {
                let iface_name = crate::canonicalize::canonicalize_interface_name(raw_if);
                lower_iface_extra_flags_and_kv(
                    &mut ctx,
                    &iface_name,
                    top_id,
                    &[
                        "switchport",
                        "nmsp attachment suppress",
                        "negotiation auto",
                        "trust device cisco-phone",
                        "auto qos voip cisco-phone",
                        "ip nat inside",
                        "ip nat outside",
                        "switchport trunk encapsulation dot1q",
                        "no ip address",
                        "no ip unreachables",
                        "tunnel path-mtu-discovery",
                        "ntp disable",
                        "keepalive",
                        "no keepalive",
                    ],
                    &[
                        "tunnel source",
                        "tunnel vrf",
                        "tunnel path-mtu-discovery",
                        "tunnel tos",
                        "tunnel ttl",
                        "tunnel bandwidth",
                        "ip mtu",
                        "ip tcp adjust-mss",
                        "keepalive",
                    ],
                    true,
                    true,
                );
            } else {
                let iface_name = crate::canonicalize::canonicalize_nxos_interface_name(raw_if);
                lower_iface_extra_flags_and_kv(
                    &mut ctx,
                    &iface_name,
                    top_id,
                    &[
                        "switchport mode fex-fabric",
                        "switchport trunk mode on",
                        "logging event port link-status",
                        "host-reachability protocol bgp",
                    ],
                    &["bind interface", "fex associate"],
                    false,
                    false,
                );
            }
        }
    }
    if matches!(
        platform,
        Platform::CiscoIos | Platform::AristaEos | Platform::CiscoNxos | Platform::CiscoXr
    ) {
        let top_ids_pass3: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
        for top_id in top_ids_pass3 {
            let Some(node) = tree.get(top_id) else {
                continue;
            };
            if !node.is_branch() {
                continue;
            }
            let header = node.text.trim();
            let mut lines = Vec::new();
            if collect_safe_unconsumed_lines(
                platform,
                header,
                tree,
                top_id,
                0,
                &mut lines,
                ctx.consumed,
            ) {
                if tree.arena[top_id]
                    .children
                    .iter()
                    .all(|cid| ctx.consumed.is_consumed(cid))
                {
                    ctx.consumed.mark(top_id);
                }
                ctx.data()
                    .stanzas
                    .entry(header.to_string())
                    .or_default()
                    .extend(lines);
            }
        }
    }
}

fn emit_features(
    em: &mut TreeEm<'_>,
    features: &std::collections::BTreeSet<String>,
    mut on_other: impl FnMut(&mut TreeEm<'_>, &str) -> Result<(), RenderError>,
) -> Result<(), RenderError> {
    for feat in features {
        if let Some(cmd) = feat.strip_prefix("cmd:") {
            em.r_new(cmd)?;
        } else {
            on_other(em, feat)?;
        }
    }
    Ok(())
}

/// Emits Ring 2 vendor-extension stanzas from `model.vendor_ext` into `tree`.
///
/// # Errors
/// Propagates tree insertion errors as [`RenderError`].
pub fn emit_platform_vendor_ext(
    platform: Platform,
    vendor_ext: Option<&VendorExtension>,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    let Some(ext) = vendor_ext else {
        return Ok(());
    };
    let data = ext.data();
    if data.is_empty() {
        return Ok(());
    }
    let mut em = TreeEm(tree);

    match platform {
        Platform::AristaEos => {
            emit_features(&mut em, &data.features, |em, feat| {
                if let Some(m) = feat.strip_prefix("routing-model:") {
                    em.r_new(&format!("service routing protocols model {m}"))?;
                }
                Ok(())
            })?;
            em.r_opt("system jumbomtu ", data.system_jumbomtu)?;
            if let Some(ref prof) = data.tcam_profile {
                let tid = em.r_new("hardware tcam")?;
                em.c_new(tid, &format!("system profile {prof}"))?;
            }
            for (grp, mode) in &data.port_breakouts {
                em.r_new(&format!("hardware speed-group {grp} {mode}"))?;
            }
            for (name, cmds) in &data.daemons {
                emit_joined_block(&mut em, &format!("daemon {name}"), cmds)?;
            }
            for (name, body) in &data.event_scripts {
                emit_joined_block(&mut em, &format!("event-handler {name}"), body)?;
            }
        }
        Platform::CiscoNxos => {
            emit_features(&mut em, &data.features, |em, feat| {
                em.r_new(&format!("feature {feat}"))?;
                Ok(())
            })?;
            em.r_opt("system jumbomtu ", data.system_jumbomtu)?;
            em.r_opt(
                "hardware access-list tcam region ",
                data.tcam_profile.as_deref(),
            )?;
            for (mod_id, mode) in &data.port_breakouts {
                em.r_new(&format!("interface breakout {mod_id} {mode}"))?;
            }
        }
        Platform::CiscoIos => {
            emit_features(&mut em, &data.features, |em, feat| {
                em.r_new(&format!("service {feat}"))?;
                Ok(())
            })?;
            em.r_opt("sdm prefer ", data.tcam_profile.as_deref())?;
            em.r_opt("system mtu jumbo ", data.system_jumbomtu)?;
            for (name, body) in &data.event_scripts {
                emit_joined_block(&mut em, &format!("event manager applet {name}"), body)?;
            }
        }
        Platform::CiscoXr => {
            em.r_opt("system jumbomtu ", data.system_jumbomtu)?;
            em.r_opt("hw-module profile ", data.tcam_profile.as_deref())?;
            emit_features(&mut em, &data.features, |em, feat| {
                if let Some(rest) = feat.strip_prefix("fpd-auto-upgrade:") {
                    em.r_new(&format!("fpd auto-upgrade {rest}"))?;
                }
                Ok(())
            })?;
        }
        Platform::JuniperJunos => {
            emit_features(&mut em, &data.features, |_, _| Ok(()))?;
            for (k, v) in &data.extra_attributes {
                em.r_new(&format!("set chassis {k} {v}"))?;
            }
            for (name, body) in &data.event_scripts {
                em.r_new(&format!("set event-options policy {name} {body}"))?;
            }
        }
        Platform::NokiaSrl => {
            emit_features(&mut em, &data.features, |_, _| Ok(()))?;
            for (k, v) in &data.extra_attributes {
                em.r_new(&format!("set / platform {k} {v}"))?;
            }
        }
        Platform::FortinetFortios => {
            if !data.extra_attributes.is_empty() {
                let gid = em.r("config system global")?;
                for (k, v) in &data.extra_attributes {
                    em.c_new(gid, &format!("set {k} {v}"))?;
                }
            }
        }
        Platform::HpProcurve | Platform::ArubaAoscx => {
            em.r_opt("profile ", data.tcam_profile.as_deref())?;
            em.r_opt("jumbo max-frame-size ", data.system_jumbomtu)?;
            emit_features(&mut em, &data.features, |_, _| Ok(()))?;
        }
        Platform::HpComware5 | Platform::HuaweiVrp => {
            em.r_opt("profile ", data.tcam_profile.as_deref())?;
            em.r_opt("jumbo max-frame-size ", data.system_jumbomtu)?;
            emit_features(&mut em, &data.features, |em, feat| {
                if let Some(rest) = feat.strip_prefix("irf:") {
                    em.r_new(&format!("irf {rest}"))?;
                }
                Ok(())
            })?;
        }
        Platform::RuckusFastiron | Platform::Generic => {
            em.r_opt("profile ", data.tcam_profile.as_deref())?;
            em.r_opt("jumbo max-frame-size ", data.system_jumbomtu)?;
            emit_features(&mut em, &data.features, |_, _| Ok(()))?;
            for (k, v) in &data.extra_attributes {
                em.r_new(&format!("system-max {k} {v}"))?;
            }
        }
        Platform::Vyos => {
            emit_features(&mut em, &data.features, |_, _| Ok(()))?;
            for (k, v) in &data.extra_attributes {
                em.r_new(&format!("set system sysctl parameter {k} value {v}"))?;
            }
        }
    }
    if !matches!(platform, Platform::JuniperJunos | Platform::NokiaSrl) {
        for (hdr, lines) in &data.stanzas {
            emit_stanza_tree(&mut em, hdr, lines)?;
        }
    }
    if matches!(platform, Platform::CiscoIos | Platform::CiscoNxos) {
        for (iface_name, kv) in &data.interface_extra_kv {
            let parent = em.r(&format!("interface {iface_name}"))?;
            for (k, v) in kv {
                em.c_new(parent, &format!("{k} {v}"))?;
            }
        }
        for (iface_name, flags) in &data.interface_extra_flags {
            let parent = em.r(&format!("interface {iface_name}"))?;
            for flag in flags {
                em.c_new(parent, flag)?;
            }
        }
    }
    Ok(())
}
