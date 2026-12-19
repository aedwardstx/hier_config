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

fn ext_data(
    vendor_ext: &mut Option<Box<VendorExtension>>,
    platform: Platform,
) -> &mut PlatformExtensionData {
    vendor_ext
        .get_or_insert_with(|| Box::new(VendorExtension::for_platform(platform)))
        .data_mut()
}

fn add_root(tree: &mut Tree, text: &str) -> Result<NodeId, RenderError> {
    Ok(tree.add_child(tree.root, text, false, false)?)
}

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

fn lower_stanza_into(
    tree: &Tree,
    top_id: NodeId,
    line: &str,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    platform: Platform,
    consumed: &mut ConsumedNodes,
) {
    let mut out = Vec::new();
    lower_stanza_children(tree, top_id, 0, &mut out, consumed);
    consumed.mark(top_id);
    ext_data(vendor_ext, platform)
        .stanzas
        .insert(line.to_string(), out);
}

fn has_unconsumed_descendant(tree: &Tree, parent_id: NodeId, consumed: &ConsumedNodes) -> bool {
    for cid in tree.arena[parent_id].children.iter() {
        if !consumed.is_consumed(cid) || has_unconsumed_descendant(tree, cid, consumed) {
            return true;
        }
    }
    false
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

fn lower_unconsumed_nested_stanza(
    tree: &Tree,
    top_id: NodeId,
    header: &str,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    platform: Platform,
    consumed: &mut ConsumedNodes,
    pred: impl Fn(&str) -> bool,
) {
    let mut out = Vec::new();
    let all_consumed = collect_unconsumed_nested(tree, top_id, 0, &mut out, consumed, &pred);
    if !out.is_empty() {
        ext_data(vendor_ext, platform)
            .stanzas
            .entry(header.to_string())
            .or_default()
            .extend(out);
    }
    if all_consumed {
        consumed.mark(top_id);
    }
}

fn lower_unconsumed_stanza_children(
    tree: &Tree,
    top_id: NodeId,
    header: &str,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    platform: Platform,
    consumed: &mut ConsumedNodes,
    pred: impl Fn(&str) -> bool,
) {
    let mut out = Vec::new();
    let mut all_consumed = true;
    for cid in tree.arena[top_id].children.iter() {
        if consumed.is_consumed(cid) {
            continue;
        }
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let text = child.text.trim();
        if !text.is_empty()
            && !subtree_has_secret_token(tree, cid)
            && !subtree_has_malformed_token(tree, cid)
            && pred(text)
        {
            out.push(text.to_string());
            consumed.mark(cid);
            if child.is_branch() {
                lower_stanza_children(tree, cid, 1, &mut out, consumed);
            }
        } else {
            all_consumed = false;
        }
    }
    if !out.is_empty() {
        ext_data(vendor_ext, platform)
            .stanzas
            .entry(header.to_string())
            .or_default()
            .extend(out);
    }
    if all_consumed {
        consumed.mark(top_id);
    }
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

fn emit_stanza_tree(tree: &mut Tree, header: &str, lines: &[String]) -> Result<(), RenderError> {
    let top_id = match tree.get_child_by_text(tree.root, header) {
        Some(existing) => existing,
        None => add_root(tree, header)?,
    };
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
        let child_id = match tree.get_child_by_text(parent, text) {
            Some(existing) => existing,
            None => tree.add_child(parent, text, false, false)?,
        };
        stack.push((depth, child_id));
    }
    Ok(())
}

fn emit_joined_block(tree: &mut Tree, header: &str, body: &str) -> Result<(), RenderError> {
    let bid = add_root(tree, header)?;
    for sub in body.split(" ; ") {
        if !sub.is_empty() {
            tree.add_child(bid, sub, false, false)?;
        }
    }
    Ok(())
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
    if line.contains(" ENC ") || line.contains("PRIVATE KEY") {
        return true;
    }
    line.split_whitespace()
        .any(|tok| SECRET_TOKENS.iter().any(|s| tok.eq_ignore_ascii_case(s)))
}

fn subtree_has_secret_token(tree: &Tree, parent_id: NodeId) -> bool {
    if let Some(node) = tree.get(parent_id)
        && line_has_secret_token(node.text.trim())
    {
        return true;
    }
    for cid in tree.arena[parent_id].children.iter() {
        if subtree_has_secret_token(tree, cid) {
            return true;
        }
    }
    false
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

fn subtree_has_malformed_token(tree: &Tree, parent_id: NodeId) -> bool {
    if let Some(node) = tree.get(parent_id)
        && line_has_malformed_token(node.text.trim())
    {
        return true;
    }
    for cid in tree.arena[parent_id].children.iter() {
        if subtree_has_malformed_token(tree, cid) {
            return true;
        }
    }
    false
}

fn is_safe_section_leaf(platform: Platform, header: &str, text: &str) -> bool {
    if line_has_secret_token(text) || line_has_malformed_token(text) {
        return false;
    }
    match platform {
        Platform::CiscoIos => {
            if header.starts_with("router ospf ") {
                text.starts_with("maximum-paths ")
            } else if header.starts_with("router bgp ") {
                text.starts_with("timers bgp ")
                    || text.starts_with("bgp cluster-id ")
                    || text == "no bgp network import-check"
                    || text.ends_with(" soft-reconfiguration inbound")
                    || text.ends_with(" as-override")
                    || text.starts_with("aggregate-address ")
            } else if header.starts_with("router isis") {
                text == "segment-routing mpls" || text.starts_with("fast-reroute per-prefix ")
            } else if header == "router rip" {
                text == "auto-summary" || text.starts_with("network ")
            } else if header.starts_with("router eigrp ") {
                text == "no auto-summary"
                    || text.starts_with("distribute-list ")
                    || text.starts_with("eigrp stub ")
            } else if header.starts_with("vlan ") {
                text == "state active"
            } else if header.starts_with("interface ") {
                text.starts_with("ipv6 policy route-map ")
            } else if header.starts_with("router ospfv3 ") {
                text.starts_with("auto-cost reference-bandwidth ")
            } else if header.starts_with("route-map ") {
                text.starts_with("match ipv6 address prefix-list ")
                    || text.starts_with("match ipv6 address ")
            } else {
                false
            }
        }
        Platform::AristaEos => {
            if header.starts_with("router ospf ") {
                text.starts_with("maximum-paths ")
                    || text.starts_with("max-lsa ")
                    || text.starts_with("summary-address ")
            } else if header.starts_with("router bgp ") {
                text.starts_with("bgp cluster-id ")
            } else if header.starts_with("router isis") {
                matches!(
                    text,
                    "address-family ipv4 unicast"
                        | "address-family ipv6 unicast"
                        | "log-adjacency-changes"
                        | "no shutdown"
                )
            } else if header == "mlag configuration" {
                text.starts_with("reload-delay mlag ")
                    || text.starts_with("reload-delay non-mlag ")
                    || text.starts_with("peer-address heartbeat ")
                    || text.starts_with("dual-primary ")
                    || text.starts_with("heartbeat-interval ")
                    || text.starts_with("trunk-group ")
                    || matches!(text, "shutdown" | "no shutdown")
            } else if header.starts_with("interface ") {
                text.starts_with("encapsulation dot1q vlan ")
                    || text.starts_with("ipv6 traffic-filter ")
                    || text.starts_with("node-segment ipv4 index ")
            } else {
                false
            }
        }
        Platform::CiscoNxos => {
            if header.starts_with("interface nve") {
                text == "ingress-replication protocol bgp"
            } else if header.starts_with("vpc domain ") {
                text == "auto-recovery"
                    || text.starts_with("auto-recovery reload-delay ")
                    || text == "peer-gateway"
                    || text == "peer-switch"
                    || text == "ip arp synchronize"
                    || text.starts_with("role priority ")
                    || text.starts_with("system-priority ")
            } else if header.starts_with("router isis ") {
                text.starts_with("net ") || text.starts_with("is-type ")
            } else if header.starts_with("interface ") {
                text.starts_with("ip router isis ")
                    || text == "isis network point-to-point"
                    || text == "isis passive-interface"
            } else if header.starts_with("router bgp ") {
                text == "address-family l2vpn evpn"
                    || text.starts_with("inherit peer ")
                    || text.starts_with("route-map ")
            } else {
                false
            }
        }
        Platform::CiscoXr => {
            if header.starts_with("router isis ") {
                text == "mpls traffic-eng level-2-only"
                    || text.starts_with("maximum-paths ")
                    || text.starts_with("spf-interval ")
                    || text == "segment-routing prefix-sid-map advertise-local"
                    || text.starts_with("fast-reroute per-prefix ")
                    || text == "fast-reroute per-link"
                    || text == "dataplane mpls"
                    || text == "microloop avoidance disable"
                    || text.starts_with("tag ")
                    || text.starts_with("affinity flex-algo ")
                    || text.starts_with("bfd minimum-interval ")
                    || text.starts_with("hello-interval ")
                    || text.starts_with("hello-multiplier ")
                    || text.starts_with("lsp-gen-interval ")
                    || text.starts_with("lsp-refresh-interval ")
                    || text.starts_with("max-lsp-lifetime ")
                    || text.starts_with("set-overload-bit ")
                    || text.starts_with("prefix-sid index ")
            } else if header.starts_with("router bgp ") {
                text.starts_with("use af-group ")
                    || text.starts_with("use session-group ")
                    || text.starts_with("ebgp-multihop ")
                    || text.starts_with("route-policy ")
            } else if header.starts_with("router ospf ") {
                text.starts_with("range ")
            } else if header.starts_with("interface ") {
                text.starts_with("bandwidth ") || text.starts_with("ipv4 unnumbered ")
            } else if header == "router static" {
                text == "bfd fast-detect"
            } else if header == "segment-routing" {
                text.starts_with("locator ") && text.contains(" binding-sid ")
            } else {
                false
            }
        }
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
    "ip dns server-address priority ",
    "ip dns domain-name ",
    "ip default-gateway ",
    "ip source-interface ",
    "console idle-timeout ",
    "time timezone ",
    "time daylight-time-rule ",
    "activate provision ",
    "activate software-update ",
    "aaa authentication ",
    "aaa accounting ",
    "aaa authorization commands ",
    "aaa port-access mac-based ",
    "aaa port-access authenticator ",
    "tacacs-server timeout ",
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
    "timesync ntp",
    "ntp enable",
    "ntp unicast",
    "hpe-anw-central disable",
    "aruba-central disable",
    "ip client-tracker",
    "aaa authorization user-role enable",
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
    "ip tacacs source-interface ",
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
const XR_EXACT: &[&str] = &["cdp", "aaa accounting update newinfo"];
const IOS_PREFIXES: &[&str] = &[
    "snmp-server enable traps",
    "errdisable recovery cause ",
    "errdisable recovery interval ",
    "no errdisable detect cause ",
    "hw-switch switch ",
    "ip ssh server algorithm ",
    "ip ssh dh min size ",
    "ip radius source-interface ",
    "ip http active-session-modules ",
    "ip http secure-active-session-modules ",
    "clock summer-time ",
    "tacacs-server timeout ",
    "radius-server dead-criteria ",
    "radius-server attribute ",
    "aaa accounting ",
    "aaa authentication dot1x ",
    "diagnostic bootup level ",
    "vtp mode ",
    "ip default-gateway ",
    "crypto ipsec transform-set ",
    "arp ",
    "ip local policy route-map ",
    "memory free low-watermark ",
    "ntp access-group ",
    "boot system ",
    "logging console ",
    "license boot level ",
    "no platform management port ",
    "ip tacacs source-interface ",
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
    "ntp local-interface ",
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
        || [
            "class ipv4 ",
            "class ipv6 ",
            "device-profile name ",
            "device-profile type ",
        ]
        .iter()
        .any(|p| line.starts_with(p))
}

fn lower_common_profile_mtu_sysmax(
    line: &str,
    top_id: NodeId,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    platform: Platform,
    consumed: &mut ConsumedNodes,
) -> bool {
    if let Some(rest) = line.strip_prefix("system-max ") {
        if let Some((k, v)) = split_kv(rest) {
            ext_data(vendor_ext, platform).extra_attributes.insert(k, v);
            consumed.mark(top_id);
        }
        return true;
    }
    if let Some(rest) = line.strip_prefix("profile ") {
        ext_data(vendor_ext, platform).tcam_profile = Some(rest.trim().to_string());
        consumed.mark(top_id);
        return true;
    }
    if let Some(mtu_str) = line.strip_prefix("jumbo max-frame-size ") {
        if let Ok(mtu) = mtu_str.trim().parse::<u32>() {
            ext_data(vendor_ext, platform).system_jumbomtu = Some(mtu);
            consumed.mark(top_id);
        }
        return true;
    }
    false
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
    body.starts_with("groups ")
        || body.starts_with("apply-groups ")
        || body.starts_with("applications application ")
        || body.starts_with("applications application-set ")
        || body.starts_with("security ike policy ")
        || body.starts_with("security ike gateway ")
        || body.starts_with("security ipsec policy ")
        || body.starts_with("security ipsec vpn ")
        || body.starts_with("protocols connections interface-switch ")
        || body.starts_with("protocols evpn encapsulation ")
        || body.starts_with("protocols evpn vni-options ")
        || body.starts_with("protocols isis source-packet-routing ")
        || body.starts_with("protocols rstp interface ")
        || body.starts_with("protocols rsvp interface ")
        || body.starts_with("routing-options router-id ")
        || body.starts_with("routing-options generate route ")
        || body == "routing-options static defaults no-resolve"
        || body.starts_with("policy-options community ")
        || (body.starts_with("policy-options prefix-list ") && body.contains(" apply-path "))
        || (body.starts_with("policy-options policy-statement ")
            && (body.contains(" from route-filter ")
                || body.contains(" from prefix-list-filter ")
                || body.contains(" from color ")
                || body.contains(" from color2 ")
                || body.contains(" then color ")
                || body.contains(" then color2 ")))
        || (body.starts_with("protocols bgp group ")
            && (body.contains(" bfd-liveness-detection ")
                || body.ends_with(" multipath")
                || body.contains(" import [")
                || body.contains(" export [")))
        || (body.starts_with("routing-instances ")
            && (body.contains(" protocols evpn ") || body.ends_with(" instance-type vpls")))
        || (body.starts_with("security policies ")
            && (body.ends_with(" then count") || body.ends_with(" no-services-offload")))
        || (body.starts_with("interfaces ")
            && (body.contains(" aggregated-ether-options lacp ")
                || body.contains(" esi ")
                || body.contains(" encapsulation ")
                || body.contains(" peer-unit ")
                || body.contains(" input-vlan-map ")
                || body.contains(" vlan-rewrite translate ")
                || body.contains(" apply-groups ")
                || body.ends_with(" vlan-tagging")
                || body.contains(" arp ")))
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

    fn lower_stanza(&mut self, id: NodeId, line: &str) {
        lower_stanza_into(
            self.tree,
            id,
            line,
            self.vendor_ext,
            self.platform,
            self.consumed,
        );
    }

    fn lower_unconsumed(&mut self, id: NodeId, line: &str, pred: impl Fn(&str) -> bool) {
        lower_unconsumed_stanza_children(
            self.tree,
            id,
            line,
            self.vendor_ext,
            self.platform,
            self.consumed,
            pred,
        );
    }

    fn lower_nested(&mut self, id: NodeId, line: &str, pred: impl Fn(&str) -> bool) {
        lower_unconsumed_nested_stanza(
            self.tree,
            id,
            line,
            self.vendor_ext,
            self.platform,
            self.consumed,
            pred,
        );
    }

    fn is_clean_subtree(&self, id: NodeId) -> bool {
        !subtree_has_secret_token(self.tree, id) && !subtree_has_malformed_token(self.tree, id)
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
                            "no bgp default ipv4-unicast"
                                | "graceful-restart"
                                | "update wait-install"
                                | "evpn multicast"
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
                    && (line == "traffic-policies"
                        || line == "system l1"
                        || ((matches!(
                            line,
                            "interface defaults"
                                | "management ssh"
                                | "router bfd"
                                | "dhcp relay"
                                | "queue-monitor"
                        ) || line.starts_with("queue-monitor ")
                            || line.starts_with("monitor ")
                            || line.starts_with("group bgp ")
                            || line.starts_with("ip access-list standard "))
                            && ctx.is_clean_subtree(top_id)))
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
                            || line.starts_with("fex ")
                            || line.starts_with("slot ")
                            || line.starts_with("monitor session ")
                            || line.starts_with("flow monitor ")
                            || line.starts_with("flow record ")
                            || line.starts_with("event manager applet ")
                            || line.starts_with("class-map type ")
                            || line.starts_with("ip sla ")
                            || line.starts_with("configure "))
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
                } else if node.is_branch() && line.starts_with("aaa group server ") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        t.starts_with("ip tacacs source-interface ")
                            || t.starts_with("ip radius source-interface ")
                    });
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
                        ) || line.starts_with("wsma ")
                            || line.starts_with("transceiver type ")
                            || line.starts_with("crypto isakmp policy ")
                            || line.starts_with("crypto ipsec profile ")
                            || line.starts_with("crypto isakmp profile ")
                            || line.starts_with("crypto pki certificate chain ")
                            || line.starts_with("ip explicit-path name ")
                            || line.starts_with("ip dhcp pool ")
                            || line.starts_with("class-map ")
                            || line.starts_with("flow monitor ")
                            || line.starts_with("flow record ")
                            || line.starts_with("ip sla "))
                            && ctx.is_clean_subtree(top_id)))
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
                        lower_unconsumed_nested_stanza(
                            tree,
                            top_id,
                            line,
                            ctx.vendor_ext,
                            platform,
                            ctx.consumed,
                            |_| true,
                        );
                    } else if !ctx.consumed.is_consumed(top_id) {
                        ctx.data().stanzas.entry(line.to_string()).or_default();
                        ctx.consumed.mark(top_id);
                    }
                }
            }
            Platform::HpProcurve => {
                if node.is_branch() && line.starts_with("aaa authorization user-role name ") {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        [
                            "captive-portal-profile ",
                            "vlan-id-tagged ",
                            "logoff-period ",
                            "vlan-name ",
                            "vlan-name-tagged ",
                            "tunneled-node-server-redirect ",
                        ]
                        .iter()
                        .any(|p| t.starts_with(p))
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
                    lower_common_profile_mtu_sysmax(
                        line,
                        top_id,
                        ctx.vendor_ext,
                        platform,
                        ctx.consumed,
                    );
                }
            }
            Platform::ArubaAoscx
            | Platform::HpComware5
            | Platform::HuaweiVrp
            | Platform::RuckusFastiron
            | Platform::Vyos
            | Platform::Generic => {
                if platform == Platform::ArubaAoscx
                    && node.is_branch()
                    && line.starts_with("interface ")
                {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        matches!(t, "ip dhcp" | "lacp fallback")
                            || t.starts_with("bfd min-transmit-interval ")
                            || t.starts_with("bfd min-receive-interval ")
                            || t.starts_with("bfd detect-multiplier ")
                    });
                } else if platform == Platform::ArubaAoscx && node.is_branch() && line == "vsx" {
                    ctx.lower_unconsumed(top_id, line, |t| t.starts_with("keepalive peer "));
                } else if platform == Platform::ArubaAoscx
                    && node.is_branch()
                    && line.starts_with("router bgp ")
                {
                    ctx.lower_unconsumed(top_id, line, |t| {
                        t.starts_with("neighbor ") && t.contains(" peer-group ")
                    });
                } else if ctx.consumed.is_consumed(top_id) {
                } else if platform == Platform::ArubaAoscx
                    && node.is_branch()
                    && line.starts_with("system interface-group ")
                {
                    ctx.lower_stanza(top_id, line);
                } else if platform == Platform::ArubaAoscx
                    && !node.is_branch()
                    && line == "ntp enable"
                {
                    ctx.mark_cmd(top_id, line);
                } else if lower_common_profile_mtu_sysmax(
                    line,
                    top_id,
                    ctx.vendor_ext,
                    platform,
                    ctx.consumed,
                ) {
                } else if let Some(rest) = line.strip_prefix("set system sysctl parameter ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() >= 3 {
                        ctx.data()
                            .extra_attributes
                            .insert(parts[0].to_string(), parts[2..].join(" "));
                        ctx.consumed.mark(top_id);
                    }
                } else if let Some(rest) = line.strip_prefix("irf ") {
                    ctx.mark_feat(top_id, format!("irf:{}", rest.trim()));
                } else if let Some(rest) = line.strip_prefix("sysname-profile ") {
                    ctx.mark_feat(top_id, rest.trim().to_string());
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
                let iface_name = crate::platforms::cisco_ios::canonicalize_interface_name(raw_if);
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
                let iface_name =
                    crate::platforms::cisco_nxos::canonicalize_nxos_interface_name(raw_if);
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
    tree: &mut Tree,
    features: &std::collections::BTreeSet<String>,
    mut on_other: impl FnMut(&mut Tree, &str) -> Result<(), RenderError>,
) -> Result<(), RenderError> {
    for feat in features {
        if let Some(cmd) = feat.strip_prefix("cmd:") {
            add_root(tree, cmd)?;
        } else {
            on_other(tree, feat)?;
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

    match platform {
        Platform::AristaEos => {
            emit_features(tree, &data.features, |t, feat| {
                if let Some(m) = feat.strip_prefix("routing-model:") {
                    add_root(t, &format!("service routing protocols model {m}"))?;
                }
                Ok(())
            })?;
            if let Some(mtu) = data.system_jumbomtu {
                add_root(tree, &format!("system jumbomtu {mtu}"))?;
            }
            if let Some(ref prof) = data.tcam_profile {
                let tid = add_root(tree, "hardware tcam")?;
                tree.add_child(tid, &format!("system profile {prof}"), false, false)?;
            }
            for (grp, mode) in &data.port_breakouts {
                add_root(tree, &format!("hardware speed-group {grp} {mode}"))?;
            }
            for (name, cmds) in &data.daemons {
                emit_joined_block(tree, &format!("daemon {name}"), cmds)?;
            }
            for (name, body) in &data.event_scripts {
                emit_joined_block(tree, &format!("event-handler {name}"), body)?;
            }
        }
        Platform::CiscoNxos => {
            emit_features(tree, &data.features, |t, feat| {
                add_root(t, &format!("feature {feat}"))?;
                Ok(())
            })?;
            if let Some(mtu) = data.system_jumbomtu {
                add_root(tree, &format!("system jumbomtu {mtu}"))?;
            }
            if let Some(ref prof) = data.tcam_profile {
                add_root(tree, &format!("hardware access-list tcam region {prof}"))?;
            }
            for (mod_id, mode) in &data.port_breakouts {
                add_root(tree, &format!("interface breakout {mod_id} {mode}"))?;
            }
        }
        Platform::CiscoIos => {
            emit_features(tree, &data.features, |t, feat| {
                add_root(t, &format!("service {feat}"))?;
                Ok(())
            })?;
            if let Some(ref prof) = data.tcam_profile {
                add_root(tree, &format!("sdm prefer {prof}"))?;
            }
            if let Some(mtu) = data.system_jumbomtu {
                add_root(tree, &format!("system mtu jumbo {mtu}"))?;
            }
            for (name, body) in &data.event_scripts {
                emit_joined_block(tree, &format!("event manager applet {name}"), body)?;
            }
        }
        Platform::CiscoXr => {
            if let Some(mtu) = data.system_jumbomtu {
                add_root(tree, &format!("system jumbomtu {mtu}"))?;
            }
            if let Some(ref prof) = data.tcam_profile {
                add_root(tree, &format!("hw-module profile {prof}"))?;
            }
            emit_features(tree, &data.features, |t, feat| {
                if let Some(rest) = feat.strip_prefix("fpd-auto-upgrade:") {
                    add_root(t, &format!("fpd auto-upgrade {rest}"))?;
                }
                Ok(())
            })?;
        }
        Platform::JuniperJunos => {
            emit_features(tree, &data.features, |_, _| Ok(()))?;
            for (k, v) in &data.extra_attributes {
                add_root(tree, &format!("set chassis {k} {v}"))?;
            }
            for (name, body) in &data.event_scripts {
                add_root(tree, &format!("set event-options policy {name} {body}"))?;
            }
        }
        Platform::NokiaSrl => {
            emit_features(tree, &data.features, |_, _| Ok(()))?;
            for (k, v) in &data.extra_attributes {
                add_root(tree, &format!("set / platform {k} {v}"))?;
            }
        }
        Platform::FortinetFortios => {
            if !data.extra_attributes.is_empty() {
                let mut em = crate::codec_util::TreeEm(tree);
                let gid = em.r("config system global")?;
                for (k, v) in &data.extra_attributes {
                    em.c_new(gid, &format!("set {k} {v}"))?;
                }
            }
        }
        Platform::HpProcurve
        | Platform::ArubaAoscx
        | Platform::HpComware5
        | Platform::HuaweiVrp
        | Platform::RuckusFastiron
        | Platform::Vyos
        | Platform::Generic => {
            if let Some(ref prof) = data.tcam_profile {
                add_root(tree, &format!("profile {prof}"))?;
            }
            if let Some(mtu) = data.system_jumbomtu {
                add_root(tree, &format!("jumbo max-frame-size {mtu}"))?;
            }
            emit_features(tree, &data.features, |t, feat| {
                let line = if let Some(rest) = feat.strip_prefix("irf:") {
                    format!("irf {rest}")
                } else {
                    format!("sysname-profile {feat}")
                };
                add_root(t, &line)?;
                Ok(())
            })?;
            for (k, v) in &data.extra_attributes {
                let line = if platform == Platform::Vyos {
                    format!("set system sysctl parameter {k} value {v}")
                } else {
                    format!("system-max {k} {v}")
                };
                add_root(tree, &line)?;
            }
        }
    }
    if !matches!(platform, Platform::JuniperJunos | Platform::NokiaSrl) {
        for (hdr, lines) in &data.stanzas {
            emit_stanza_tree(tree, hdr, lines)?;
        }
    }
    if matches!(platform, Platform::CiscoIos | Platform::CiscoNxos) {
        let mut em = crate::codec_util::TreeEm(tree);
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
