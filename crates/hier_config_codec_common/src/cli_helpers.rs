//! Shared CLI tree emission and IOS-like dialect helpers used across multiple vendor-family crates.

#![allow(clippy::missing_errors_doc)]

use crate::canonicalize::{canonicalize_eos_interface_name, canonicalize_interface_name};
pub use crate::codec_util::{copy_children_verbatim, mask_to_prefix_len};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::SecretValue;
use hier_config_ir::codec::RenderError;
use hier_config_ir::primitives::IpPrefix;
use hier_config_ir::routing::{
    BgpConditionalAdvertisement, BgpMaximumPrefix, BgpNeighbor, BgpPeerGroup, BgpProcess,
};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, PrefixList, PrefixListEntry, StaticRoute,
    StaticRouteNextHop,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

/// Default sequence step used when synthesizing ACL entry sequence numbers.
pub const ACL_SEQ_STEP: u32 = 10;

/// Synthetic policy prefix used by Arista EOS `neighbor ... import-localpref`.
pub const EOS_IMPORT_LOCALPREF_PREFIX: &str = "__eos_import_localpref_";

/// Dialect selector for IOS-like CLI platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IosDialect {
    /// Cisco IOS / IOS-XE.
    CiscoIos,
    /// Arista EOS.
    AristaEos,
    /// Cisco NX-OS.
    CiscoNxos,
    /// Cisco IOS-XR.
    CiscoXr,
    /// Aruba AOS-CX.
    ArubaAoscx,
}

/// Compact tree emission helper wrapping `&mut Tree` and a `dedup` flag.
#[derive(Debug)]
pub struct Emitter<'a> {
    /// Mutable reference to the target configuration tree.
    pub tree: &'a mut Tree,
    /// Whether to deduplicate inserted child lines.
    pub dedup: bool,
}

impl<'a> Emitter<'a> {
    /// Creates a new [`Emitter`].
    #[inline]
    pub const fn new(tree: &'a mut Tree, dedup: bool) -> Self {
        Self { tree, dedup }
    }

    /// Inserts a child line under `parent`.
    #[inline]
    pub fn line(&mut self, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
        Ok(add_line(self.tree, parent, text, self.dedup)?)
    }

    /// Conditionally inserts a child line under `parent`.
    #[inline]
    pub fn flag(&mut self, parent: NodeId, cond: bool, text: &str) -> Result<(), RenderError> {
        if cond {
            add_line(self.tree, parent, text, self.dedup)?;
        }
        Ok(())
    }

    /// Conditionally inserts multiple child lines under `parent`.
    #[inline]
    pub fn flags(&mut self, parent: NodeId, items: &[(bool, &str)]) -> Result<(), RenderError> {
        for &(cond, text) in items {
            if cond {
                add_line(self.tree, parent, text, self.dedup)?;
            }
        }
        Ok(())
    }

    /// Conditionally inserts `"{prefix} {v}"` when `val` is `Some(v)`.
    #[inline]
    pub fn opt<T: std::fmt::Display>(
        &mut self,
        parent: NodeId,
        val: Option<T>,
        prefix: &str,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            add_line(self.tree, parent, &format!("{prefix} {v}"), self.dedup)?;
        }
        Ok(())
    }

    /// Conditionally inserts `"{prefix} {v}"` when `val` is `Some(v)`.
    #[inline]
    pub fn opt_str(
        &mut self,
        parent: NodeId,
        val: Option<&str>,
        prefix: &str,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            add_line(self.tree, parent, &format!("{prefix} {v}"), self.dedup)?;
        }
        Ok(())
    }

    /// Conditionally formats and inserts `f(v)` when `val` is `Some(v)`.
    #[inline]
    pub fn opt_fmt<T>(
        &mut self,
        parent: NodeId,
        val: Option<T>,
        f: impl FnOnce(T) -> String,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            add_line(self.tree, parent, &f(v), self.dedup)?;
        }
        Ok(())
    }
}

/// Adds a child line to `tree` under `parent` (deduplicating when `dedup` is true).
#[inline]
pub fn add_line(
    tree: &mut Tree,
    parent: NodeId,
    text: &str,
    dedup: bool,
) -> Result<NodeId, hier_config_core::TreeError> {
    tree.add_child(parent, text, dedup, dedup)
}

/// Adds a child line to `tree` under `parent` without deduplication.
#[inline]
pub fn add_line_f(
    tree: &mut Tree,
    parent: NodeId,
    text: &str,
) -> Result<NodeId, hier_config_core::TreeError> {
    tree.add_child(parent, text, false, false)
}

/// Adds a child line to `tree` under `parent` with deduplication.
#[inline]
pub fn add_line_t(
    tree: &mut Tree,
    parent: NodeId,
    text: &str,
) -> Result<NodeId, hier_config_core::TreeError> {
    tree.add_child(parent, text, true, true)
}

/// Strips `prefix` from `line`, trims, and parses into `T`.
#[inline]
pub fn strip_parse<T: std::str::FromStr>(line: &str, prefix: &str) -> Option<T> {
    line.strip_prefix(prefix)?.trim().parse::<T>().ok()
}

/// Parses `permit` or `deny` into an [`AclAction`].
#[inline]
#[must_use]
pub fn parse_acl_action(tok: &str) -> Option<AclAction> {
    match tok {
        "permit" => Some(AclAction::Permit),
        "deny" => Some(AclAction::Deny),
        _ => None,
    }
}

/// Formats an [`AclAction`] as `"permit"` or `"deny"`.
#[inline]
#[must_use]
pub const fn format_acl_action(action: AclAction) -> &'static str {
    match action {
        AclAction::Permit => "permit",
        AclAction::Deny => "deny",
    }
}

/// Synthesizes a 10-step ACL sequence number when `seq` is `None`.
#[must_use]
pub fn synth_acl_seq(seq: Option<u32>, idx: usize) -> u32 {
    seq.unwrap_or_else(|| {
        u32::try_from(idx + 1)
            .unwrap_or(u32::MAX / ACL_SEQ_STEP)
            .saturating_mul(ACL_SEQ_STEP)
    })
}

/// Converts a contiguous IPv4 wildcard mask to its prefix length (`0..=32`).
#[must_use]
pub fn wildcard_to_prefix_len(wildcard: Ipv4Addr) -> Option<u8> {
    let mask = Ipv4Addr::from(!u32::from(wildcard));
    mask_to_prefix_len(mask)
}

/// Parses a comma-separated VLAN list containing single IDs and `a-b` ranges (`1..=4094`).
#[must_use]
pub fn parse_vlan_list(spec: &str) -> Option<BTreeSet<u16>> {
    let mut out = BTreeSet::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start = a.trim().parse::<u16>().ok()?;
            let end = b.trim().parse::<u16>().ok()?;
            if start == 0 || end > 4094 || start > end {
                return None;
            }
            for v in start..=end {
                out.insert(v);
            }
        } else {
            let v = p.parse::<u16>().ok()?;
            if v == 0 || v > 4094 {
                return None;
            }
            out.insert(v);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Formats a sorted set of VLAN IDs into compact comma-separated ranges (`10,20-22,30`).
#[must_use]
pub fn format_vlan_ranges(vlans: &BTreeSet<u16>) -> String {
    let mut out = String::new();
    let mut iter = vlans.iter().copied();
    let Some(mut start) = iter.next() else {
        return out;
    };
    let mut end = start;
    for vid in iter {
        if vid != end.saturating_add(1) {
            append_vlan_range(&mut out, start, end);
            start = vid;
        }
        end = vid;
    }
    append_vlan_range(&mut out, start, end);
    out
}

fn append_vlan_range(out: &mut String, start: u16, end: u16) {
    if !out.is_empty() {
        out.push(',');
    }
    if start == end {
        let _ = write!(out, "{start}");
    } else {
        let _ = write!(out, "{start}-{end}");
    }
}

/// Extracts trailing digits from a bundle interface name (e.g. `Port-Channel10` -> `10`).
#[must_use]
pub fn extract_bundle_number(name: &str) -> Option<u32> {
    let digits: String = name
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

/// Parses IOS / EOS / NX-OS / XR `maximum-prefix <limit> [<threshold>] [restart <min>] [warning-only]`
/// tokens (after the `maximum-prefix` keyword).
#[must_use]
pub fn parse_bgp_maximum_prefix(tokens: &[&str]) -> Option<BgpMaximumPrefix> {
    let (&limit_s, mut rest) = tokens.split_first()?;
    let limit = limit_s.parse::<u32>().ok().filter(|&n| n > 0)?;
    let mut mp = BgpMaximumPrefix::new(limit);
    while !rest.is_empty() {
        match rest {
            ["warning-only", tail @ ..] => {
                mp.warning_only = true;
                rest = tail;
            }
            ["restart", restart_s, tail @ ..] => {
                let restart_mins = restart_s.parse::<u16>().ok().filter(|&m| m > 0)?;
                mp.restart_minutes = Some(restart_mins);
                rest = tail;
            }
            [pct_s, tail @ ..] if mp.threshold_pct.is_none() => {
                let pct = pct_s
                    .parse::<u8>()
                    .ok()
                    .filter(|&p| (1..=100).contains(&p))?;
                mp.threshold_pct = Some(pct);
                rest = tail;
            }
            _ => return None,
        }
    }
    Some(mp)
}

/// Parses Arista EOS `maximum-routes <limit> [warning-limit <val> [percent]] [warning-only]`
/// tokens (after the `maximum-routes` keyword), allowing `limit == 0` (unlimited in EOS).
#[must_use]
pub fn parse_eos_bgp_maximum_routes(tokens: &[&str]) -> Option<BgpMaximumPrefix> {
    let (&limit_s, mut rest) = tokens.split_first()?;
    let limit = limit_s.parse::<u32>().ok()?;
    let mut mp = BgpMaximumPrefix::new(limit);
    while !rest.is_empty() {
        match rest {
            ["warning-only", tail @ ..] => {
                mp.warning_only = true;
                rest = tail;
            }
            ["warning-limit", val_s, "percent", tail @ ..] => {
                let pct = val_s
                    .parse::<u8>()
                    .ok()
                    .filter(|&p| (1..=100).contains(&p))?;
                mp.threshold_pct = Some(pct);
                rest = tail;
            }
            ["warning-limit", val_s, tail @ ..] => {
                let _count = val_s.parse::<u32>().ok()?;
                rest = tail;
            }
            _ => return None,
        }
    }
    Some(mp)
}

/// Formats a [`BgpMaximumPrefix`] as a canonical IOS / EOS / NX-OS / XR
/// `maximum-prefix ...` command (without the leading `neighbor <peer>` prefix).
#[must_use]
pub fn format_bgp_maximum_prefix(mp: BgpMaximumPrefix) -> String {
    let mut out = format!("maximum-prefix {}", mp.limit);
    if let Some(pct) = mp.threshold_pct {
        let _ = write!(out, " {pct}");
    }
    if let Some(mins) = mp.restart_minutes {
        let _ = write!(out, " restart {mins}");
    }
    if mp.warning_only {
        out.push_str(" warning-only");
    }
    out
}

/// Lowers an `ip prefix-list <name> [seq <n>] permit|deny <prefix> [ge <n>] [le <n>]` line.
pub fn lower_prefix_list_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text
        .strip_prefix("ip prefix-list ")
        .or_else(|| text.strip_prefix("ipv6 prefix-list "))
    else {
        return false;
    };
    let Some((name, tail)) = rest.split_once(char::is_whitespace) else {
        return false;
    };
    parse_prefix_list_entry(name, tail.trim(), false, model)
}

/// Parses a prefix-list entry body (`[seq <n> | <n>] permit|deny <prefix> [ge|le|eq <n>]`)
/// and inserts it into `model.policy.prefix_lists`.
pub fn parse_prefix_list_entry(
    name: &str,
    entry_text: &str,
    allow_bare_seq_and_eq: bool,
    model: &mut NeutralConfig,
) -> bool {
    let tokens: Vec<&str> = entry_text.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let mut idx = 0;
    let sequence = if tokens.get(idx) == Some(&"seq") {
        let Some(seq) = tokens.get(idx + 1).and_then(|s| s.parse::<u32>().ok()) else {
            return false;
        };
        idx += 2;
        Some(seq)
    } else if allow_bare_seq_and_eq && let Some(Ok(seq)) = tokens.get(idx).map(|s| s.parse::<u32>())
    {
        idx += 1;
        Some(seq)
    } else {
        None
    };

    let Some(action) = tokens.get(idx).and_then(|t| parse_acl_action(t)) else {
        return false;
    };
    idx += 1;
    let Some(prefix) = tokens.get(idx).and_then(|s| s.parse::<IpPrefix>().ok()) else {
        return false;
    };
    idx += 1;

    let (mut min_prefix_len, mut max_prefix_len) = (None, None);
    while idx < tokens.len() {
        let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok()) else {
            return false;
        };
        match tokens[idx] {
            "ge" => min_prefix_len = Some(val),
            "le" => max_prefix_len = Some(val),
            "eq" if allow_bare_seq_and_eq => {
                min_prefix_len = Some(val);
                max_prefix_len = Some(val);
            }
            _ => return false,
        }
        idx += 2;
    }

    model
        .policy_mut()
        .prefix_lists
        .entry_mut_or_insert_with(name, || PrefixList {
            name: name.to_string(),
            entries: Vec::new(),
        })
        .entries
        .push(PrefixListEntry {
            sequence,
            action,
            prefix,
            min_prefix_len,
            max_prefix_len,
        });
    true
}

/// Emits prefix-lists for IOS, EOS, NX-OS, or AOS-CX.
pub fn emit_prefix_lists(
    tree: &mut Tree,
    prefix_lists: &hier_config_ir::CatalogMap<PrefixList>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    for pl in prefix_lists.values() {
        if pl.name.starts_with("__junos_rf_") {
            continue;
        }
        for (idx, entry) in pl.entries.iter().enumerate() {
            let family = if entry.prefix.is_ipv6() { "ipv6" } else { "ip" };
            let mut line = format!("{family} prefix-list {}", pl.name);
            let seq = if dialect == IosDialect::ArubaAoscx {
                Some(synth_acl_seq(entry.sequence, idx))
            } else {
                entry.sequence
            };
            if let Some(s) = seq {
                let _ = write!(line, " seq {s}");
            }
            let _ = write!(
                line,
                " {} {}",
                format_acl_action(entry.action),
                entry.prefix
            );
            if let Some(ge) = entry.min_prefix_len {
                let _ = write!(line, " ge {ge}");
            }
            if let Some(le) = entry.max_prefix_len {
                let _ = write!(line, " le {le}");
            }
            add_line(tree, tree.root, &line, dedup)?;
        }
    }
    Ok(())
}

/// Formats a static route line for EOS, NX-OS, IOS-XR, or Aruba AOS-CX.
pub fn format_cidr_static_route(
    route: &StaticRoute,
    dialect: IosDialect,
) -> Result<String, RenderError> {
    let mut line = if dialect == IosDialect::CiscoXr {
        route.prefix.to_string()
    } else {
        let kw = if route.prefix.is_ipv6() {
            "ipv6 route"
        } else {
            "ip route"
        };
        if dialect == IosDialect::AristaEos && route.vrf != DEFAULT_VRF {
            format!("{kw} vrf {} {}", route.vrf, route.prefix)
        } else {
            format!("{kw} {}", route.prefix)
        }
    };
    match &route.next_hop {
        StaticRouteNextHop::Ip { address } => {
            let _ = write!(line, " {address}");
        }
        StaticRouteNextHop::Interface { interface } => {
            let _ = write!(line, " {interface}");
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            let _ = write!(line, " {interface} {address}");
        }
        StaticRouteNextHop::Discard => {
            line.push_str(if dialect == IosDialect::ArubaAoscx {
                " blackhole"
            } else {
                " Null0"
            });
        }
        StaticRouteNextHop::NextVrf { vrf } => {
            let (platform, feature) = match dialect {
                IosDialect::CiscoXr => (Platform::CiscoXr, "static_route.next_vrf".to_string()),
                IosDialect::AristaEos => (
                    Platform::AristaEos,
                    format!("next-vrf static route ({vrf})"),
                ),
                IosDialect::ArubaAoscx => {
                    (Platform::ArubaAoscx, "static_route.next_vrf".to_string())
                }
                _ => (Platform::CiscoNxos, "static_route.next_vrf".to_string()),
            };
            return Err(RenderError::UnsupportedFeature { platform, feature });
        }
    }
    if dialect == IosDialect::ArubaAoscx && route.vrf != DEFAULT_VRF {
        let _ = write!(line, " vrf {}", route.vrf);
    }
    if let Some(ad) = route.admin_distance {
        if dialect == IosDialect::ArubaAoscx {
            let _ = write!(line, " distance {ad}");
        } else {
            let _ = write!(line, " {ad}");
        }
    }
    if let Some(tag) = route.tag {
        let _ = write!(line, " tag {tag}");
    }
    if !matches!(dialect, IosDialect::CiscoXr | IosDialect::ArubaAoscx)
        && let Some(track) = route.track_id
    {
        let _ = write!(line, " track {track}");
    }
    Ok(line)
}

/// Emits VLAN stanzas for IOS, EOS, NX-OS, or AOS-CX.
pub fn emit_vlans(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let mut e = Emitter::new(tree, dialect == IosDialect::CiscoIos);
    let inactive_cmd = if matches!(dialect, IosDialect::AristaEos | IosDialect::CiscoNxos) {
        "state suspend"
    } else {
        "shutdown"
    };
    for vlan in model.vlans().into_iter().flat_map(BTreeMap::values) {
        let node = e.line(e.tree.root, &format!("vlan {}", vlan.id))?;
        e.opt_str(node, vlan.name.as_deref(), "name")?;
        e.flag(node, !vlan.is_active(), inactive_cmd)?;
        if dialect == IosDialect::AristaEos
            && let Some(ext) = &vlan.extensions
        {
            for tg in &ext.trunk_groups {
                e.line(node, &format!("trunk group {tg}"))?;
            }
        }
        if dialect == IosDialect::CiscoNxos {
            if let Some(ext) = &vlan.extensions {
                e.opt_str(node, ext.private_vlan_mode.as_deref(), "private-vlan")?;
                e.opt_str(
                    node,
                    ext.private_vlan_association.as_deref(),
                    "private-vlan association",
                )?;
            }
            if let Some(vni) = model
                .vxlan_vnis()
                .into_iter()
                .flat_map(BTreeMap::values)
                .find(|v| !v.is_l3 && v.vlan == Some(vlan.id))
            {
                e.line(node, &format!("vn-segment {}", vni.vni))?;
            }
        }
        e.flag(
            node,
            dialect == IosDialect::ArubaAoscx
                && model
                    .multicast()
                    .and_then(|m| m.igmp_snooping_vlans.get(&vlan.id))
                    .is_some_and(|s| s.enabled),
            "ip igmp snooping enable",
        )?;
    }
    Ok(())
}

/// Emits VRF stanzas for IOS, EOS, XR, or AOS-CX.
pub fn emit_vrfs(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let mut e = Emitter::new(tree, dialect == IosDialect::CiscoIos);
    let hdr_prefix = match dialect {
        IosDialect::CiscoIos => "vrf definition",
        IosDialect::AristaEos => "vrf instance",
        _ => "vrf",
    };
    for vrf in model.vrfs.values() {
        let node = e.line(e.tree.root, &format!("{hdr_prefix} {}", vrf.name))?;
        e.opt_str(node, vrf.description.as_deref(), "description")?;
        if dialect != IosDialect::CiscoXr {
            e.opt_str(node, vrf.route_distinguisher.as_deref(), "rd")?;
        }
        if matches!(dialect, IosDialect::CiscoIos | IosDialect::AristaEos) {
            for rt in &vrf.import_route_targets {
                e.line(node, &format!("route-target import {rt}"))?;
            }
            for rt in &vrf.export_route_targets {
                e.line(node, &format!("route-target export {rt}"))?;
            }
        }
        if dialect == IosDialect::CiscoIos {
            e.flag(node, vrf.ipv4_routing == Some(true), "address-family ipv4")?;
            e.flag(node, vrf.ipv6_routing == Some(true), "address-family ipv6")?;
            crate::ospf_vrf_codecs::emit_ios_vrf_leak_children(e.tree, node, &vrf.name, model)?;
        } else if dialect == IosDialect::CiscoXr {
            crate::ospf_vrf_codecs::emit_xr_vrf_leak_children(e.tree, node, vrf, model)?;
        }
    }
    Ok(())
}

/// Emits BGP `maximum-paths` statements for IOS, EOS, NX-OS, or AOS-CX.
pub fn emit_bgp_maximum_paths(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let mut e = Emitter::new(tree, dedup);
    let mp = proc
        .maximum_paths
        .or(if dedup { proc.maximum_paths_ebgp } else { None });
    e.opt(parent_id, mp, "maximum-paths")?;
    if dialect != IosDialect::ArubaAoscx {
        e.opt(parent_id, proc.maximum_paths_ibgp, "maximum-paths ibgp")?;
        e.opt(parent_id, proc.maximum_paths_eibgp, "maximum-paths eibgp")?;
    }
    Ok(())
}

/// Emits BGP `network` statements for IOS, EOS, NX-OS, or AOS-CX.
pub fn emit_bgp_networks(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let is_ios = dialect == IosDialect::CiscoIos;
    for prefix in &proc.networks {
        let rm_suffix = if dialect == IosDialect::ArubaAoscx {
            String::new()
        } else {
            proc.network_policies
                .get(prefix)
                .map_or_else(String::new, |rm| format!(" route-map {rm}"))
        };
        let line = match (is_ios, prefix) {
            (true, IpPrefix::V4(v4)) => {
                let c = v4.canonical();
                format!("network {} mask {}{rm_suffix}", c.addr(), c.mask())
            }
            _ => format!("network {prefix}{rm_suffix}"),
        };
        add_line(tree, parent_id, &line, is_ios)?;
    }
    Ok(())
}

/// Emits BGP `aggregate-address` statements for IOS, EOS, or AOS-CX.
pub fn emit_bgp_aggregates(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let is_ios = dialect == IosDialect::CiscoIos;
    for agg in &proc.aggregates {
        let mut line = match (is_ios, agg.prefix) {
            (true, IpPrefix::V4(v4)) => {
                let c = v4.canonical();
                format!("aggregate-address {} {}", c.addr(), c.mask())
            }
            _ => format!("aggregate-address {}", agg.prefix),
        };
        if agg.summary_only {
            line.push_str(" summary-only");
        }
        if dialect == IosDialect::AristaEos && proc.advertise_only_aggregates.contains(&agg.prefix)
        {
            line.push_str(" advertise-only");
        }
        add_line(tree, parent_id, &line, is_ios)?;
    }
    Ok(())
}

/// Emits BGP `redistribute <proto> [route-map <rm>]` statements across IOS-family dialects.
pub fn emit_bgp_redistributions(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
    default_ospf_id: Option<&str>,
    default_eigrp_asn: Option<u32>,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let connected_kw = if dialect == IosDialect::CiscoNxos {
        "direct"
    } else {
        "connected"
    };
    let ospf_kw = default_ospf_id.map_or_else(|| "ospf".to_string(), |id| format!("ospf {id}"));
    let eigrp_kw = default_eigrp_asn.map(|asn| format!("eigrp {asn}"));
    let entries: [(bool, &str, Option<&String>); 5] = [
        (
            proc.redistribute_connected,
            connected_kw,
            proc.redistribute_connected_policy.as_ref(),
        ),
        (
            proc.redistribute_static,
            "static",
            proc.redistribute_static_policy.as_ref(),
        ),
        (
            proc.redistribute_ospf,
            &ospf_kw,
            proc.redistribute_ospf_policy.as_ref(),
        ),
        (
            dialect != IosDialect::ArubaAoscx && proc.redistribute_rip,
            "rip",
            proc.redistribute_rip_policy.as_ref(),
        ),
        (
            eigrp_kw.is_some() && proc.redistribute_eigrp,
            eigrp_kw.as_deref().unwrap_or(""),
            proc.redistribute_eigrp_policy.as_ref(),
        ),
    ];
    for (enabled, proto, policy) in entries {
        if enabled {
            let line = match policy {
                Some(rm) => format!("redistribute {proto} route-map {rm}"),
                None => format!("redistribute {proto}"),
            };
            add_line(tree, parent_id, &line, dedup)?;
        }
    }
    Ok(())
}

fn parse_remove_private_as_flags(rest: &[&str]) -> Option<(bool, bool)> {
    let mut all = false;
    let mut replace_as = false;
    for tok in rest {
        match *tok {
            "all" => all = true,
            "replace-as" => replace_as = true,
            _ => return None,
        }
    }
    Some((all, replace_as))
}

macro_rules! apply_bgp_peer_common {
    ($peer:expr, $tokens:expr, $dialect:expr) => {{
        let canon_iface = |raw: &str| match $dialect {
            IosDialect::AristaEos => canonicalize_eos_interface_name(raw),
            IosDialect::ArubaAoscx => raw.to_string(),
            _ => canonicalize_interface_name(raw),
        };
        match $tokens {
            ["remote-as", asn_s] => asn_s.parse::<u32>().is_ok_and(|asn| {
                $peer.remote_as = Some(asn);
                true
            }),
            ["update-source", iface] => {
                $peer.update_source = Some(canon_iface(iface));
                true
            }
            ["update-source", kind, num] if $dialect == IosDialect::AristaEos => {
                $peer.update_source = Some(canon_iface(&format!("{kind}{num}")));
                true
            }
            ["ebgp-multihop"] => {
                $peer.ebgp_multihop = Some(255);
                true
            }
            ["ebgp-multihop", ttl_s] => ttl_s.parse::<u8>().is_ok_and(|ttl| {
                $peer.ebgp_multihop = Some(ttl);
                true
            }),
            ["password", pw] => {
                $peer.password = Some(SecretValue::new(*pw));
                true
            }
            ["password", enc @ ("0" | "7"), pw] => {
                let stored = if *enc == "0" {
                    (*pw).to_string()
                } else {
                    format!("{enc} {pw}")
                };
                $peer.password = Some(SecretValue::new(stored));
                true
            }
            ["route-map", rm_name, dir @ ("in" | "out")] => {
                if *dir == "in" {
                    $peer.import_policy = Some((*rm_name).to_string());
                } else {
                    $peer.export_policy = Some((*rm_name).to_string());
                }
                true
            }
            ["next-hop-self"] => {
                $peer.next_hop_self = true;
                true
            }
            ["next-hop-self", "all"] if $dialect == IosDialect::AristaEos => {
                $peer.next_hop_self = true;
                true
            }
            ["route-reflector-client"] => {
                $peer.route_reflector_client = true;
                true
            }
            ["send-community", rest @ ..]
                if $dialect == IosDialect::ArubaAoscx
                    || ($dialect == IosDialect::AristaEos
                        && rest
                            .iter()
                            .all(|t| matches!(*t, "standard" | "extended" | "large" | "both")))
                    || ($dialect != IosDialect::AristaEos
                        && matches!(rest, [] | ["standard" | "both" | "extended"])) =>
            {
                $peer.send_community = true;
                true
            }
            ["default-originate"] => {
                $peer.default_originate = true;
                true
            }
            ["default-originate", "route-map", rm_name] => {
                $peer.default_originate = true;
                $peer.default_originate_route_map = Some((*rm_name).to_string());
                true
            }
            ["additional-paths" | "add-path", "send"] => {
                $peer.add_path_send = true;
                true
            }
            ["additional-paths" | "add-path", "receive"] => {
                $peer.add_path_receive = true;
                true
            }
            ["additional-paths" | "add-path", "send", "receive"]
            | ["additional-paths" | "add-path", "receive", "send"] => {
                $peer.add_path_send = true;
                $peer.add_path_receive = true;
                true
            }
            ["local-as", asn_s, rest @ ..] => asn_s.parse::<u32>().is_ok_and(|asn| {
                $peer.local_as = Some(asn);
                for &tok in rest {
                    if tok == "no-prepend" {
                        $peer.local_as_no_prepend = true;
                    } else if tok == "replace-as" {
                        $peer.local_as_replace_as = true;
                    }
                }
                true
            }),
            ["allowas-in"] => {
                $peer.allowas_in = Some(3);
                true
            }
            ["allowas-in", count_s] => count_s.parse::<u8>().is_ok_and(|c| {
                $peer.allowas_in = Some(c);
                true
            }),
            ["as-override"] => {
                $peer.as_override = true;
                true
            }
            ["maximum-prefix", rest @ ..] => parse_bgp_maximum_prefix(rest).is_some_and(|mp| {
                $peer.maximum_prefix = Some(mp);
                true
            }),
            ["maximum-routes", rest @ ..] if $dialect == IosDialect::AristaEos => {
                parse_eos_bgp_maximum_routes(rest).is_some_and(|mp| {
                    $peer.maximum_prefix = Some(mp);
                    true
                })
            }
            ["remove-private-as" | "remove-private-AS", rest @ ..] => {
                if $dialect == IosDialect::AristaEos {
                    if rest.is_empty() {
                        $peer.remove_private_as = true;
                        true
                    } else {
                        false
                    }
                } else if let Some((all, replace_as)) = parse_remove_private_as_flags(rest) {
                    $peer.remove_private_as = true;
                    $peer.remove_private_as_all |= all;
                    $peer.remove_private_as_replace_as |= replace_as;
                    true
                } else {
                    false
                }
            }
            ["filter-list", list_name, dir @ ("in" | "out")]
                if $dialect != IosDialect::AristaEos =>
            {
                if *dir == "in" {
                    $peer.filter_list_in = Some((*list_name).to_string());
                } else {
                    $peer.filter_list_out = Some((*list_name).to_string());
                }
                true
            }
            [
                "advertise-map",
                adv_map,
                kind @ ("exist-map" | "non-exist-map"),
                cond_map,
            ] if $dialect != IosDialect::AristaEos => {
                $peer
                    .conditional_advertisements
                    .push(BgpConditionalAdvertisement {
                        advertise_map: (*adv_map).to_string(),
                        condition_map: (*cond_map).to_string(),
                        advertise_when_exists: *kind == "exist-map",
                    });
                true
            }
            ["weight", w_s] => w_s.parse::<u32>().is_ok_and(|w| {
                $peer.weight = Some(w);
                true
            }),
            ["distribute-list", acl_name, dir @ ("in" | "out")] => {
                if *dir == "in" {
                    $peer.distribute_list_in = Some((*acl_name).to_string());
                } else {
                    $peer.distribute_list_out = Some((*acl_name).to_string());
                }
                true
            }
            ["capability", "extended-nexthop"] | ["extended-nexthop"] => {
                $peer.extended_nexthop = true;
                true
            }
            ["next-hop-v6"] if $dialect == IosDialect::AristaEos => {
                $peer.extended_nexthop = true;
                true
            }
            ["shutdown"] => {
                $peer.enabled = Some(false);
                true
            }
            _ => false,
        }
    }};
}

/// Applies `neighbor <peer_ip> <tokens...>` attributes for Cisco IOS, Arista EOS, or Aruba AOS-CX.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn apply_bgp_neighbor_tokens(
    peer_ip: IpAddr,
    tokens: &[&str],
    dialect: IosDialect,
    proc: &mut BgpProcess,
) -> bool {
    let nbr = proc
        .neighbors
        .entry(peer_ip)
        .or_insert_with(|| BgpNeighbor::new(peer_ip));
    match tokens {
        ["peer-group", pg_name] if dialect != IosDialect::ArubaAoscx => {
            nbr.peer_group = Some((*pg_name).to_string());
            return true;
        }
        ["peer", "group", pg_name] if dialect == IosDialect::AristaEos => {
            nbr.peer_group = Some((*pg_name).to_string());
            return true;
        }
        ["activate"] => {
            nbr.activated = Some(true);
            return true;
        }
        ["import-localpref", lp_s] if dialect == IosDialect::AristaEos => {
            if let Ok(lp) = lp_s.parse::<u32>() {
                let synth = format!("{EOS_IMPORT_LOCALPREF_PREFIX}{lp}");
                if nbr.import_policy.is_none() {
                    nbr.import_policy = Some(synth);
                } else if !nbr.import_policy_chain.contains(&synth) {
                    nbr.import_policy_chain.push(synth);
                }
                return true;
            }
            return false;
        }
        _ => {}
    }
    apply_bgp_peer_common!(nbr, tokens, dialect)
}

/// Applies `neighbor <pg_name> <tokens...>` attributes for Cisco IOS or Arista EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn apply_bgp_peer_group_tokens(
    pg_name: &str,
    tokens: &[&str],
    dialect: IosDialect,
    proc: &mut BgpProcess,
) -> bool {
    if tokens == ["peer-group"] || (dialect == IosDialect::AristaEos && tokens == ["peer", "group"])
    {
        proc.peer_groups
            .entry(pg_name.to_string())
            .or_insert_with(|| BgpPeerGroup::new(pg_name));
        return true;
    }
    let pg = proc
        .peer_groups
        .entry(pg_name.to_string())
        .or_insert_with(|| BgpPeerGroup::new(pg_name));
    match tokens {
        ["activate"] => return true,
        ["import-localpref", lp_s] if dialect == IosDialect::AristaEos => {
            if let Ok(lp) = lp_s.parse::<u32>() {
                pg.import_policy = Some(format!("{EOS_IMPORT_LOCALPREF_PREFIX}{lp}"));
                return true;
            }
            return false;
        }
        _ => {}
    }
    apply_bgp_peer_common!(pg, tokens, dialect)
}
