//! Pure cross-vendor canonicalization and parsing helpers shared across codec crates.

use hier_config_core::{NodeId, Tree};
use hier_config_ir::primitives::IpProtocol;
use hier_config_ir::residual::ConsumedNodes;
use std::borrow::Cow;

/// Expands abbreviated interface names using a `(prefix, canonical)` lookup table.
#[must_use]
pub fn canonicalize_interface_name_by_table<'a>(
    raw: &'a str,
    table: &[(&str, &str)],
) -> Cow<'a, str> {
    let trimmed = raw.trim();
    let Some(digit_idx) = trimmed.find(|c: char| c.is_ascii_digit()) else {
        return Cow::Borrowed(trimmed);
    };
    let (prefix, suffix) = trimmed.split_at(digit_idx);
    let prefix_trimmed = prefix.trim_end();
    for &(abbr, canonical) in table {
        if prefix_trimmed.eq_ignore_ascii_case(abbr) {
            return if prefix == canonical {
                Cow::Borrowed(trimmed)
            } else {
                Cow::Owned(format!("{canonical}{suffix}"))
            };
        }
    }
    Cow::Borrowed(trimmed)
}

const IOS_IFACE_PREFIXES: &[(&str, &str)] = &[
    ("fa", "FastEthernet"),
    ("fast", "FastEthernet"),
    ("fastethernet", "FastEthernet"),
    ("gi", "GigabitEthernet"),
    ("gig", "GigabitEthernet"),
    ("gigabitethernet", "GigabitEthernet"),
    ("te", "TenGigabitEthernet"),
    ("ten", "TenGigabitEthernet"),
    ("tengigabitethernet", "TenGigabitEthernet"),
    ("twe", "TwentyFiveGigE"),
    ("twentyfivegige", "TwentyFiveGigE"),
    ("twentyfivegigabitethernet", "TwentyFiveGigE"),
    ("fo", "FortyGigabitEthernet"),
    ("forty", "FortyGigabitEthernet"),
    ("fortygigabitethernet", "FortyGigabitEthernet"),
    ("hu", "HundredGigE"),
    ("hundred", "HundredGigE"),
    ("hundredgige", "HundredGigE"),
    ("hundredgigabitethernet", "HundredGigE"),
    ("po", "Port-channel"),
    ("port-channel", "Port-channel"),
    ("portchannel", "Port-channel"),
    ("lo", "Loopback"),
    ("loopback", "Loopback"),
    ("vl", "Vlan"),
    ("vlan", "Vlan"),
    ("tu", "Tunnel"),
    ("tunnel", "Tunnel"),
    ("e", "Ethernet"),
    ("eth", "Ethernet"),
    ("ethernet", "Ethernet"),
    ("appgi", "AppGigabitEthernet"),
    ("appgigabitethernet", "AppGigabitEthernet"),
    ("null", "Null"),
];

/// Zero-allocation variant of [`canonicalize_interface_name`].
#[must_use]
pub fn canonicalize_interface_name_cow(raw: &str) -> Cow<'_, str> {
    canonicalize_interface_name_by_table(raw, IOS_IFACE_PREFIXES)
}

/// Expands abbreviated Cisco IOS interface names to canonical full names.
///
/// Covers standard IOS prefixes (`Fa`, `Gi`, `Te`, `Twe`, `Fo`, `Hu`, `Po`,
/// `Lo`, `Vl`, `Tu`, `Eth`) and normalizes casing (including `Port-channel`).
/// Names without a recognized prefix or numeric suffix are returned unchanged.
#[must_use]
pub fn canonicalize_interface_name(raw: &str) -> String {
    canonicalize_interface_name_cow(raw).into_owned()
}

/// Zero-allocation variant of [`canonicalize_nxos_interface_name`].
#[must_use]
pub fn canonicalize_nxos_interface_name_cow(raw: &str) -> Cow<'_, str> {
    const TABLE: &[(&str, &str)] = &[
        ("ethernet", "Ethernet"),
        ("eth", "Ethernet"),
        ("et", "Ethernet"),
        ("port-channel", "port-channel"),
        ("portchannel", "port-channel"),
        ("po", "port-channel"),
        ("loopback", "loopback"),
        ("lo", "loopback"),
        ("vlan", "Vlan"),
        ("vl", "Vlan"),
        ("mgmt", "mgmt"),
        ("null", "Null"),
    ];
    canonicalize_interface_name_by_table(raw, TABLE)
}

/// Expands abbreviated Cisco NX-OS interface names to canonical form.
///
/// Uses `port-channel` (lowercase) to match `CiscoNxosInterfaceOps::bundle_prefix`.
#[must_use]
pub fn canonicalize_nxos_interface_name(raw: &str) -> String {
    canonicalize_nxos_interface_name_cow(raw).into_owned()
}

/// Zero-allocation variant of [`canonicalize_eos_interface_name`].
#[must_use]
pub fn canonicalize_eos_interface_name_cow(raw: &str) -> Cow<'_, str> {
    const TABLE: &[(&str, &str)] = &[
        ("ethernet", "Ethernet"),
        ("eth", "Ethernet"),
        ("et", "Ethernet"),
        ("port-channel", "Port-Channel"),
        ("po", "Port-Channel"),
        ("loopback", "Loopback"),
        ("lo", "Loopback"),
        ("vlan", "Vlan"),
        ("vl", "Vlan"),
        ("management", "Management"),
        ("mgmt", "Management"),
        ("ma", "Management"),
        ("null", "Null"),
    ];
    canonicalize_interface_name_by_table(raw, TABLE)
}

/// Expands abbreviated Arista EOS interface names to their canonical long form.
#[must_use]
pub fn canonicalize_eos_interface_name(raw: &str) -> String {
    canonicalize_eos_interface_name_cow(raw).into_owned()
}

/// Resolves a numeric L4 port or common Cisco IOS TCP/UDP port alias to its
/// numeric port value (`0..=65535`).
#[must_use]
pub fn canonicalize_l4_port(token: &str) -> Option<u16> {
    let trimmed = token.trim();
    if let Ok(port) = trimmed.parse::<u16>() {
        return Some(port);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "echo" => Some(7),
        "discard" => Some(9),
        "daytime" => Some(13),
        "chargen" => Some(19),
        "ftp-data" => Some(20),
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "time" => Some(37),
        "nameserver" => Some(42),
        "whois" | "nicname" => Some(43),
        "tacacs" => Some(49),
        "domain" => Some(53),
        "bootps" => Some(67),
        "bootpc" => Some(68),
        "tftp" => Some(69),
        "gopher" => Some(70),
        "finger" => Some(79),
        "www" | "http" => Some(80),
        "pop2" => Some(109),
        "pop3" => Some(110),
        "sunrpc" => Some(111),
        "ident" => Some(113),
        "nntp" => Some(119),
        "ntp" => Some(123),
        "netbios-ns" => Some(137),
        "netbios-dgm" => Some(138),
        "netbios-ss" => Some(139),
        "imap" | "imap4" => Some(143),
        "snmp" => Some(161),
        "snmptrap" => Some(162),
        "xdmcp" => Some(177),
        "bgp" => Some(179),
        "irc" => Some(194),
        "dnsix" => Some(195),
        "mobile-ip" => Some(434),
        "https" => Some(443),
        "pim-auto-rp" => Some(496),
        "isakmp" => Some(500),
        "biff" => Some(512),
        "who" | "login" => Some(513),
        "syslog" | "cmd" => Some(514),
        "lpd" => Some(515),
        "talk" => Some(517),
        "rip" => Some(520),
        "uucp" => Some(540),
        "klogin" => Some(543),
        "kshell" => Some(544),
        "ldp" => Some(646),
        "radius" => Some(1812),
        "radius-acct" => Some(1813),
        "non500-isakmp" => Some(4500),
        _ => None,
    }
}

const EOS_PORT_ALIASES: &[(&str, &str)] = &[
    ("ftp-data", "20"),
    ("ftp", "21"),
    ("ssh", "22"),
    ("telnet", "23"),
    ("smtp", "25"),
    ("domain", "53"),
    ("dns", "53"),
    ("bootps", "67"),
    ("dhcp", "67"),
    ("bootpc", "68"),
    ("tftp", "69"),
    ("www", "80"),
    ("http", "80"),
    ("pop3", "110"),
    ("ntp", "123"),
    ("snmp", "161"),
    ("snmptrap", "162"),
    ("bgp", "179"),
    ("ldap", "389"),
    ("https", "443"),
    ("syslog", "514"),
    ("ldaps", "636"),
];

/// Zero-allocation variant of [`canonicalize_port_token`].
#[must_use]
pub fn canonicalize_port_token_cow(token: &str) -> Cow<'_, str> {
    if token.bytes().all(|b| b.is_ascii_digit()) {
        return Cow::Borrowed(token);
    }
    for &(alias, num) in EOS_PORT_ALIASES {
        if token.eq_ignore_ascii_case(alias) {
            return Cow::Borrowed(num);
        }
    }
    Cow::Borrowed(token)
}

/// Maps well-known Arista EOS L4 port aliases to their canonical numeric ports.
#[must_use]
pub fn canonicalize_port_token(token: &str) -> String {
    canonicalize_port_token_cow(token).into_owned()
}

/// Expands HP `ProCurve` port-range lists such as `"1-4,6,A1-A3,1/1-1/4,Trk1"` into
/// individual canonical port names.
#[must_use]
pub fn expand_procurve_port_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = token.split_once('-')
            && let (Some((p1, n1)), Some((p2, n2))) =
                (split_port_prefix_num(start_s), split_port_prefix_num(end_s))
            && port_range_prefixes_match(p1, p2)
            && n1 <= n2
            && n2 - n1 <= 512
        {
            for n in n1..=n2 {
                out.push(format!("{p1}{n}"));
            }
            continue;
        }
        out.push(token.to_string());
    }
    out
}

fn split_port_prefix_num(s: &str) -> Option<(&str, u32)> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let last_non_digit = trimmed.rfind(|c: char| !c.is_ascii_digit());
    let (prefix, num_s) = match last_non_digit {
        None => ("", trimmed),
        Some(idx) => (&trimmed[..=idx], &trimmed[idx + 1..]),
    };
    if num_s.is_empty() {
        return None;
    }
    let num = num_s.parse::<u32>().ok()?;
    Some((prefix, num))
}

fn port_range_prefixes_match(p1: &str, p2: &str) -> bool {
    if p1.eq_ignore_ascii_case(p2) || p2.is_empty() {
        return true;
    }
    // Support stacked shorthand like `1/A1-A4` where `p1 == "1/A"` and `p2 == "A"`.
    if let Some((_, suffix)) = p1.rsplit_once('/') {
        return !suffix.is_empty() && suffix.eq_ignore_ascii_case(p2);
    }
    false
}

/// Converts a contiguous IPv4 subnet mask bitmask to its prefix length (`0..=32`).
#[must_use]
pub fn mask_bits_to_plen(bits: u32) -> Option<u8> {
    let ones = bits.leading_ones();
    (ones + bits.trailing_zeros() == 32)
        .then(|| u8::try_from(ones).ok())
        .flatten()
}

/// Lowers every child of `node_id` via `f`, marking `node_id` consumed when all children succeed.
pub fn lower_children(
    tree: &Tree,
    node_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(NodeId, &str, bool, &mut ConsumedNodes) -> bool,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !f(cid, child.text.trim(), child.is_leaf(), consumed) {
            all_ok = false;
        }
    }
    if all_ok {
        consumed.mark(node_id);
    }
    all_ok
}

/// Lowers every leaf child of `node_id` via `f`, marking each matching child and `node_id` consumed.
pub fn lower_leaf_children(
    tree: &Tree,
    node_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(&str) -> bool,
) -> bool {
    lower_children(tree, node_id, consumed, |cid, t, is_leaf, c| {
        if is_leaf && f(t) {
            c.mark(cid);
            true
        } else {
            false
        }
    })
}

/// Parses an IP protocol keyword or number (`tcp`, `udp`, `icmp`, `6`, `17`, etc.).
#[must_use]
pub fn parse_ip_protocol(token: &str) -> Option<IpProtocol> {
    match token.trim().to_ascii_lowercase().as_str() {
        "ip" | "all" | "any" => Some(IpProtocol::Any),
        "icmp" | "1" => Some(IpProtocol::Icmp),
        "igmp" | "2" => Some(IpProtocol::Igmp),
        "tcp" | "6" => Some(IpProtocol::Tcp),
        "udp" | "17" => Some(IpProtocol::Udp),
        "gre" | "47" => Some(IpProtocol::Gre),
        "esp" | "50" => Some(IpProtocol::Esp),
        "ah" | "51" => Some(IpProtocol::Ah),
        "icmpv6" | "ipv6-icmp" | "58" => Some(IpProtocol::Icmpv6),
        "ospf" | "89" => Some(IpProtocol::Ospf),
        other => other.parse::<u8>().ok().map(IpProtocol::Number),
    }
}
