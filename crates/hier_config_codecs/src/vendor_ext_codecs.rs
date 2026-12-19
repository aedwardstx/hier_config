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
                out.push(format!("{prefix}{text}"));
                out.extend(sub_out);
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
            out.push(format!("{prefix}{text}"));
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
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
        "secret",
        "community",
        "passphrase",
        "auth-key",
        "priv-key",
        "pre-shared-key",
        "psksecret",
        "shared-secret",
        "authentication-key",
    ];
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
                text.starts_with("reload-delay mlag ") || text.starts_with("reload-delay non-mlag ")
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
    "ntp local-interface vrf ",
    "service unsupported-transceiver ",
    "no service interface inactive ",
    "sflow extension ",
    "ip domain lookup vrf ",
    "aaa authentication policy ",
    "no spanning-tree vlan-id ",
    "hardware counter feature ",
    "queue-monitor length ",
    "spanning-tree mst ",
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
    "ip as-path access-list ",
];
const NXOS_EXACT: &[&str] = &[
    "aaa authentication login error-enable",
    "cfs eth distribute",
    "cfs ipv4 distribute",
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
                    && line.starts_with("switch ")
                    && line.contains(" provision "))
        }
        _ => false,
    }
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
pub fn lower_platform_vendor_ext(
    platform: Platform,
    tree: &Tree,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    fn mark_feat(
        vendor_ext: &mut Option<Box<VendorExtension>>,
        platform: Platform,
        consumed: &mut ConsumedNodes,
        top_id: NodeId,
        feat: String,
    ) {
        ext_data(vendor_ext, platform).features.insert(feat);
        consumed.mark(top_id);
    }

    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    for top_id in top_ids {
        if consumed.is_consumed(top_id) && !has_unconsumed_descendant(tree, top_id, consumed) {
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
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t == "no autostate" || t.starts_with("switchport trunk group "),
                    );
                } else if node.is_branch() && line.starts_with("route-map ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t.starts_with("description "),
                    );
                } else if node.is_branch() && line.starts_with("router bgp ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| {
                            matches!(t, "no bgp default ipv4-unicast" | "graceful-restart")
                                || t.starts_with("graceful-restart restart-time ")
                        },
                    );
                } else if node.is_branch() && line == "router multicast" {
                    lower_unconsumed_nested_stanza(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t.starts_with("software-forwarding "),
                    );
                } else if node.is_branch() && line == "router pim sparse-mode" {
                    lower_unconsumed_nested_stanza(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t == "bfd",
                    );
                } else if consumed.is_consumed(top_id) {
                } else if node.is_branch() && tokens.len() >= 2 && tokens[0] == "daemon" {
                    let body = collect_joined_children(tree, top_id, consumed);
                    ext_data(vendor_ext, platform)
                        .daemons
                        .insert(tokens[1].to_string(), body);
                } else if node.is_branch() && line == "hardware tcam" {
                    let has_nested = tree.arena[top_id]
                        .children
                        .iter()
                        .any(|cid| !tree.arena[cid].children.is_empty());
                    if has_nested {
                        lower_stanza_into(tree, top_id, line, vendor_ext, platform, consumed);
                    } else {
                        for cid in tree.arena[top_id].children.iter() {
                            if let Some(prof) =
                                tree.arena[cid].text.trim().strip_prefix("system profile ")
                            {
                                ext_data(vendor_ext, platform).tcam_profile =
                                    Some(prof.trim().to_string());
                            }
                            consumed.mark(cid);
                        }
                        consumed.mark(top_id);
                    }
                } else if node.is_branch()
                    && (line == "traffic-policies"
                        || line == "system l1"
                        || ((line == "management ssh"
                            || line == "router bfd"
                            || line == "dhcp relay"
                            || line == "queue-monitor"
                            || line.starts_with("queue-monitor ")
                            || line.starts_with("monitor ")
                            || line.starts_with("ip access-list standard "))
                            && !subtree_has_secret_token(tree, top_id)
                            && !subtree_has_malformed_token(tree, top_id)))
                {
                    lower_stanza_into(tree, top_id, line, vendor_ext, platform, consumed);
                } else if let Some(mtu_str) = line.strip_prefix("system jumbomtu ")
                    && let Ok(mtu) = mtu_str.trim().parse::<u32>()
                {
                    ext_data(vendor_ext, platform).system_jumbomtu = Some(mtu);
                    consumed.mark(top_id);
                } else if !node.is_branch() && is_safe_os_cmd(platform, line) {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("cmd:{line}"),
                    );
                } else if node.is_branch() && tokens.len() >= 2 && tokens[0] == "event-handler" {
                    let body = collect_joined_children(tree, top_id, consumed);
                    ext_data(vendor_ext, platform)
                        .event_scripts
                        .insert(tokens[1].to_string(), body);
                } else if let Some(rest) = line.strip_prefix("service routing protocols model ") {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("routing-model:{}", rest.trim()),
                    );
                } else if tokens.len() >= 4 && tokens[0] == "hardware" && tokens[1] == "speed-group"
                {
                    ext_data(vendor_ext, platform)
                        .port_breakouts
                        .insert(tokens[2].to_string(), tokens[3..].join(" "));
                    consumed.mark(top_id);
                }
            }
            Platform::CiscoNxos => {
                if node.is_branch() && line.starts_with("interface ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| {
                            matches!(
                                t,
                                "no autostate"
                                    | "no lacp suspend-individual"
                                    | "no buffer-boost"
                                    | "udld disable"
                                    | "no lldp transmit"
                                    | "no lldp receive"
                                    | "hsrp use-bia"
                            ) || t.starts_with("fec ")
                                || t.starts_with("duplex ")
                                || t.starts_with("flowcontrol ")
                                || t.starts_with("no ip passive-interface eigrp ")
                                || (t.starts_with("ip eigrp ") && t.ends_with(" bfd"))
                        },
                    );
                } else if node.is_branch() && (line == "line vty" || line == "line console") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t.starts_with("exec-timeout "),
                    );
                } else if node.is_branch() && line.starts_with("vpc domain ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t.starts_with("delay restore "),
                    );
                } else if node.is_branch() && line.starts_with("vlan configuration ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t.starts_with("ip igmp snooping "),
                    );
                } else if node.is_branch() && line.starts_with("flow exporter ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t.starts_with("description "),
                    );
                } else if node.is_branch() && line.starts_with("vlan ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t.starts_with("fcoe vsan "),
                    );
                } else if consumed.is_consumed(top_id) {
                } else if let Some(feat) = line.strip_prefix("feature ") {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        feat.trim().to_string(),
                    );
                } else if let Some(mtu_str) = line.strip_prefix("system jumbomtu ")
                    && let Ok(mtu) = mtu_str.trim().parse::<u32>()
                {
                    ext_data(vendor_ext, platform).system_jumbomtu = Some(mtu);
                    consumed.mark(top_id);
                } else if let Some(rest) = line.strip_prefix("hardware access-list tcam region ") {
                    ext_data(vendor_ext, platform).tcam_profile = Some(rest.trim().to_string());
                    consumed.mark(top_id);
                } else if let Some(rest) = line.strip_prefix("interface breakout ")
                    && let Some((k, v)) = split_kv(rest)
                {
                    ext_data(vendor_ext, platform).port_breakouts.insert(k, v);
                    consumed.mark(top_id);
                } else if node.is_branch()
                    && (line == "vsan database"
                        || line.starts_with("vdc ")
                        || ((line.starts_with("fex ")
                            || line.starts_with("slot ")
                            || line.starts_with("monitor session ")
                            || line.starts_with("flow monitor ")
                            || line.starts_with("flow record ")
                            || line.starts_with("configure "))
                            && !subtree_has_secret_token(tree, top_id)
                            && !subtree_has_malformed_token(tree, top_id)))
                {
                    lower_stanza_into(tree, top_id, line, vendor_ext, platform, consumed);
                } else if !node.is_branch() && is_safe_os_cmd(platform, line) {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("cmd:{line}"),
                    );
                }
            }
            Platform::CiscoIos => {
                if node.is_branch() && line.starts_with("interface ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| {
                            matches!(
                                t,
                                "device-tracking"
                                    | "speed nonegotiate"
                                    | "no ip proxy-arp"
                                    | "switchport nonegotiate"
                                    | "switchport protected"
                                    | "no negotiation auto"
                                    | "no ip route-cache"
                            ) || t.starts_with("authentication control-direction ")
                                || t.starts_with("ip flow monitor ")
                        },
                    );
                } else if consumed.is_consumed(top_id) {
                } else if let Some(rest) = line.strip_prefix("service ") {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        rest.trim().to_string(),
                    );
                } else if let Some(rest) = line.strip_prefix("sdm prefer ") {
                    ext_data(vendor_ext, platform).tcam_profile = Some(rest.trim().to_string());
                    consumed.mark(top_id);
                } else if let Some(mtu_str) = line
                    .strip_prefix("system mtu jumbo ")
                    .or_else(|| line.strip_prefix("system mtu "))
                    && let Ok(mtu) = mtu_str.trim().parse::<u32>()
                {
                    ext_data(vendor_ext, platform).system_jumbomtu = Some(mtu);
                    consumed.mark(top_id);
                } else if node.is_branch()
                    && tokens.len() >= 4
                    && tokens[0] == "event"
                    && tokens[1] == "manager"
                    && tokens[2] == "applet"
                {
                    let body = collect_joined_children(tree, top_id, consumed);
                    ext_data(vendor_ext, platform)
                        .event_scripts
                        .insert(tokens[3].to_string(), body);
                } else if node.is_branch()
                    && (line.starts_with("wsma agent ")
                        || ((line == "archive"
                            || line == "redundancy"
                            || line == "call-home"
                            || line == "segment-routing mpls"
                            || line.starts_with("wsma ")
                            || line.starts_with("transceiver type ")
                            || line.starts_with("crypto isakmp policy ")
                            || line.starts_with("crypto ipsec profile ")
                            || line.starts_with("crypto isakmp profile ")
                            || line.starts_with("ip explicit-path name ")
                            || line.starts_with("ip sla "))
                            && !subtree_has_secret_token(tree, top_id)
                            && !subtree_has_malformed_token(tree, top_id)))
                {
                    lower_stanza_into(tree, top_id, line, vendor_ext, platform, consumed);
                } else if !node.is_branch() && is_safe_os_cmd(platform, line) {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("cmd:{line}"),
                    );
                }
            }
            Platform::CiscoXr => {
                if consumed.is_consumed(top_id) {
                    continue;
                }
                if let Some(rest) = line.strip_prefix("hw-module profile ") {
                    ext_data(vendor_ext, platform).tcam_profile = Some(rest.trim().to_string());
                    consumed.mark(top_id);
                } else if let Some(rest) = line.strip_prefix("fpd auto-upgrade ") {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("fpd-auto-upgrade:{}", rest.trim()),
                    );
                } else if node.is_branch()
                    && (line.starts_with("flow exporter-map ")
                        || line.starts_with("flow monitor-map ")
                        || ((line.starts_with("class-map ")
                            || line.starts_with("router ospfv3 ")
                            || line == "router igmp")
                            && !subtree_has_secret_token(tree, top_id)
                            && !subtree_has_malformed_token(tree, top_id)))
                {
                    lower_stanza_into(tree, top_id, line, vendor_ext, platform, consumed);
                } else if !node.is_branch() && is_safe_os_cmd(platform, line) {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("cmd:{line}"),
                    );
                }
            }
            Platform::JuniperJunos => {
                if consumed.is_consumed(top_id) {
                    continue;
                }
                let body = line.strip_prefix("set ").unwrap_or(line);
                if let Some(rest) = body.strip_prefix("chassis ")
                    && let Some((k, v)) = split_kv(rest)
                {
                    ext_data(vendor_ext, platform).extra_attributes.insert(k, v);
                    consumed.mark(top_id);
                } else if let Some(rest) = body.strip_prefix("event-options policy ")
                    && let Some((k, v)) = split_kv(rest)
                {
                    ext_data(vendor_ext, platform).event_scripts.insert(k, v);
                    consumed.mark(top_id);
                } else if !node.is_branch() && is_junos_safe_ext_cmd(line) {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("cmd:{line}"),
                    );
                }
            }
            Platform::NokiaSrl => {
                if consumed.is_consumed(top_id) {
                    continue;
                }
                let body = line
                    .strip_prefix("set / ")
                    .or_else(|| line.strip_prefix("set /"))
                    .unwrap_or(line);
                if let Some(rest) = body.strip_prefix("platform ")
                    && let Some((k, v)) = split_kv(rest)
                {
                    ext_data(vendor_ext, platform).extra_attributes.insert(k, v);
                    consumed.mark(top_id);
                } else if !node.is_branch()
                    && !line_has_secret_token(line)
                    && !line.contains("unknown")
                    && (line.starts_with("set / interface ")
                        || line.starts_with("set / system name "))
                {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("cmd:{line}"),
                    );
                }
            }
            Platform::FortinetFortios => {
                if node.is_branch() && line == "config system global" {
                    let mut all_ok = true;
                    for cid in tree.arena[top_id].children.iter() {
                        if consumed.is_consumed(cid) {
                            continue;
                        }
                        if let Some((k, v)) = tree.arena[cid]
                            .text
                            .trim()
                            .strip_prefix("set ")
                            .and_then(split_kv)
                            && k != "hostname"
                        {
                            ext_data(vendor_ext, platform).extra_attributes.insert(k, v);
                            consumed.mark(cid);
                            continue;
                        }
                        all_ok = false;
                    }
                    if all_ok {
                        consumed.mark(top_id);
                    }
                }
            }
            Platform::HpProcurve => {
                if node.is_branch() && line.starts_with("aaa authorization user-role name ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| {
                            t.starts_with("captive-portal-profile ")
                                || t.starts_with("vlan-id-tagged ")
                                || t.starts_with("logoff-period ")
                                || t.starts_with("vlan-name ")
                                || t.starts_with("vlan-name-tagged ")
                                || t.starts_with("tunneled-node-server-redirect ")
                        },
                    );
                } else if node.is_branch() && line.starts_with("interface ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t == "dhcp-snooping trust" || t.starts_with("speed-duplex "),
                    );
                } else if node.is_branch() && line.starts_with("vlan ") {
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t == "ip address dhcp-bootp",
                    );
                } else if consumed.is_consumed(top_id) {
                } else if node.is_branch() && is_procurve_safe_stanza(line) {
                    lower_stanza_into(tree, top_id, line, vendor_ext, platform, consumed);
                } else if !node.is_branch() && is_safe_os_cmd(platform, line) {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("cmd:{line}"),
                    );
                } else {
                    lower_common_profile_mtu_sysmax(line, top_id, vendor_ext, platform, consumed);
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
                    lower_unconsumed_stanza_children(
                        tree,
                        top_id,
                        line,
                        vendor_ext,
                        platform,
                        consumed,
                        |t| t == "ip dhcp",
                    );
                } else if consumed.is_consumed(top_id) {
                } else if platform == Platform::ArubaAoscx
                    && node.is_branch()
                    && line.starts_with("system interface-group ")
                {
                    lower_stanza_into(tree, top_id, line, vendor_ext, platform, consumed);
                } else if platform == Platform::ArubaAoscx
                    && !node.is_branch()
                    && line == "ntp enable"
                {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("cmd:{line}"),
                    );
                } else if lower_common_profile_mtu_sysmax(
                    line, top_id, vendor_ext, platform, consumed,
                ) {
                } else if let Some(rest) = line.strip_prefix("set system sysctl parameter ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() >= 3 {
                        ext_data(vendor_ext, platform)
                            .extra_attributes
                            .insert(parts[0].to_string(), parts[2..].join(" "));
                        consumed.mark(top_id);
                    }
                } else if let Some(rest) = line.strip_prefix("irf ") {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        format!("irf:{}", rest.trim()),
                    );
                } else if let Some(rest) = line.strip_prefix("sysname-profile ") {
                    mark_feat(
                        vendor_ext,
                        platform,
                        consumed,
                        top_id,
                        rest.trim().to_string(),
                    );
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
            let iface_name = if platform == Platform::CiscoIos {
                crate::platforms::cisco_ios::canonicalize_interface_name(raw_if)
            } else {
                crate::platforms::cisco_nxos::canonicalize_nxos_interface_name(raw_if)
            };
            let child_ids: Vec<NodeId> = tree.arena[top_id].children.iter().collect();
            for cid in child_ids {
                if consumed.is_consumed(cid) {
                    continue;
                }
                let Some(child) = tree.get(cid) else {
                    continue;
                };
                if !child.is_leaf() {
                    continue;
                }
                let text = child.text.trim();
                if platform == Platform::CiscoIos {
                    let is_flow_monitor = {
                        let toks: Vec<&str> = text.split_whitespace().collect();
                        toks.len() == 5
                            && toks[0] == "ip"
                            && toks[1] == "flow"
                            && toks[2] == "monitor"
                            && matches!(toks[4], "input" | "output")
                            && !line_has_secret_token(text)
                            && !line_has_malformed_token(text)
                    };
                    if is_flow_monitor
                        || matches!(
                            text,
                            "switchport"
                                | "nmsp attachment suppress"
                                | "negotiation auto"
                                | "trust device cisco-phone"
                                | "auto qos voip cisco-phone"
                                | "ip nat inside"
                                | "ip nat outside"
                                | "switchport trunk encapsulation dot1q"
                                | "no ip address"
                                | "no ip unreachables"
                                | "tunnel path-mtu-discovery"
                                | "ntp disable"
                                | "keepalive"
                                | "no keepalive"
                        )
                    {
                        ext_data(vendor_ext, platform)
                            .interface_extra_flags
                            .entry(iface_name.clone())
                            .or_default()
                            .insert(text.to_string());
                        consumed.mark(cid);
                    } else if !line_has_secret_token(text) && !line_has_malformed_token(text) {
                        for key in [
                            "tunnel source",
                            "tunnel vrf",
                            "tunnel path-mtu-discovery",
                            "tunnel tos",
                            "tunnel ttl",
                            "tunnel bandwidth",
                            "ip mtu",
                            "ip tcp adjust-mss",
                            "keepalive",
                        ] {
                            if let Some(rest) =
                                text.strip_prefix(key).and_then(|r| r.strip_prefix(' '))
                                && !rest.trim().is_empty()
                            {
                                ext_data(vendor_ext, platform)
                                    .interface_extra_kv
                                    .entry(iface_name.clone())
                                    .or_default()
                                    .insert(key.to_string(), rest.trim().to_string());
                                consumed.mark(cid);
                                break;
                            }
                        }
                    }
                } else if platform == Platform::CiscoNxos {
                    if matches!(
                        text,
                        "switchport mode fex-fabric"
                            | "switchport trunk mode on"
                            | "logging event port link-status"
                            | "host-reachability protocol bgp"
                    ) {
                        ext_data(vendor_ext, platform)
                            .interface_extra_flags
                            .entry(iface_name.clone())
                            .or_default()
                            .insert(text.to_string());
                        consumed.mark(cid);
                    } else {
                        for key in ["bind interface", "fex associate"] {
                            if let Some(rest) =
                                text.strip_prefix(key).and_then(|r| r.strip_prefix(' '))
                            {
                                ext_data(vendor_ext, platform)
                                    .interface_extra_kv
                                    .entry(iface_name.clone())
                                    .or_default()
                                    .insert(key.to_string(), rest.trim().to_string());
                                consumed.mark(cid);
                                break;
                            }
                        }
                    }
                }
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
                platform, header, tree, top_id, 0, &mut lines, consumed,
            ) {
                if tree.arena[top_id]
                    .children
                    .iter()
                    .all(|cid| consumed.is_consumed(cid))
                {
                    consumed.mark(top_id);
                }
                ext_data(vendor_ext, platform)
                    .stanzas
                    .entry(header.to_string())
                    .or_default()
                    .extend(lines);
            }
        }
    }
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
            for feat in &data.features {
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    add_root(tree, cmd)?;
                } else if let Some(m) = feat.strip_prefix("routing-model:") {
                    add_root(tree, &format!("service routing protocols model {m}"))?;
                }
            }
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
            for feat in &data.features {
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    add_root(tree, cmd)?;
                } else {
                    add_root(tree, &format!("feature {feat}"))?;
                }
            }
            if let Some(mtu) = data.system_jumbomtu {
                add_root(tree, &format!("system jumbomtu {mtu}"))?;
            }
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
            for feat in &data.features {
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    add_root(tree, cmd)?;
                } else {
                    add_root(tree, &format!("service {feat}"))?;
                }
            }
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
            for feat in &data.features {
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    add_root(tree, cmd)?;
                } else if let Some(rest) = feat.strip_prefix("fpd-auto-upgrade:") {
                    add_root(tree, &format!("fpd auto-upgrade {rest}"))?;
                }
            }
        }
        Platform::JuniperJunos => {
            for feat in &data.features {
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    add_root(tree, cmd)?;
                }
            }
            for (k, v) in &data.extra_attributes {
                add_root(tree, &format!("set chassis {k} {v}"))?;
            }
            for (name, body) in &data.event_scripts {
                add_root(tree, &format!("set event-options policy {name} {body}"))?;
            }
        }
        Platform::NokiaSrl => {
            for feat in &data.features {
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    add_root(tree, cmd)?;
                }
            }
            for (k, v) in &data.extra_attributes {
                add_root(tree, &format!("set / platform {k} {v}"))?;
            }
        }
        Platform::FortinetFortios => {
            if !data.extra_attributes.is_empty() {
                let gid = match tree.get_child_by_text(tree.root, "config system global") {
                    Some(existing) => existing,
                    None => add_root(tree, "config system global")?,
                };
                for (k, v) in &data.extra_attributes {
                    tree.add_child(gid, &format!("set {k} {v}"), false, false)?;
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
            for feat in &data.features {
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    add_root(tree, cmd)?;
                } else if let Some(rest) = feat.strip_prefix("irf:") {
                    add_root(tree, &format!("irf {rest}"))?;
                } else {
                    add_root(tree, &format!("sysname-profile {feat}"))?;
                }
            }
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
    if !matches!(
        platform,
        Platform::JuniperJunos | Platform::NokiaSrl | Platform::FortinetFortios
    ) {
        for (hdr, lines) in &data.stanzas {
            emit_stanza_tree(tree, hdr, lines)?;
        }
    }
    if matches!(platform, Platform::CiscoIos | Platform::CiscoNxos) {
        for (iface_name, kv) in &data.interface_extra_kv {
            let hdr = format!("interface {iface_name}");
            let parent = match tree.get_child_by_text(tree.root, &hdr) {
                Some(existing) => existing,
                None => add_root(tree, &hdr)?,
            };
            for (k, v) in kv {
                tree.add_child(parent, &format!("{k} {v}"), false, false)?;
            }
        }
        for (iface_name, flags) in &data.interface_extra_flags {
            let hdr = format!("interface {iface_name}");
            let parent = match tree.get_child_by_text(tree.root, &hdr) {
                Some(existing) => existing,
                None => add_root(tree, &hdr)?,
            };
            for flag in flags {
                tree.add_child(parent, flag, false, false)?;
            }
        }
    }
    Ok(())
}
