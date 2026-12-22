//! Cycle-safe IPv4/IPv6 network & service object-group resolution and ACL expansion.

use std::borrow::Cow;
use std::collections::BTreeSet;

use hier_config_ir::{
    AclLine, IpAccessList, IpPrefix as IrIpPrefix, Ipv4Prefix as IrIpv4Prefix, Ipv6AccessList,
    Ipv6AclLine, Ipv6Prefix as IrIpv6Prefix, NeutralConfig, RuntimeResolutions, ServiceObjectEntry,
};

use crate::ip_family::{IpFamily, Ipv4, Ipv6};

/// Cycle-safely expands all `src_object_group`, `dst_object_group`, and
/// `service_object_group` references in `acl` against `config`, returning an
/// equivalent flat [`IpAccessList`] with no object-group references.
///
/// Nested object-groups containing cycles are broken safely without infinite
/// recursion. Missing or empty object-groups expand to zero lines (matching no
/// packets).
#[must_use]
pub fn expand_object_groups(config: &NeutralConfig, acl: &IpAccessList) -> IpAccessList {
    expand_object_groups_with_resolutions(config, acl, None)
}

macro_rules! expand_acl_og_impl {
    ($family:ty, $list_ty:ident, $line_ty:ident, $config:expr, $acl:expr, $resolutions:expr) => {{
        let lines = expand_acl_lines_family::<$family, _>(
            $config,
            &$acl.lines,
            $resolutions,
            |l| {
                (
                    l.src_object_group.as_deref(),
                    l.dst_object_group.as_deref(),
                    l.service_object_group.as_deref(),
                )
            },
            |line, svc, src_prefix, dst_prefix| $line_ty {
                protocol: svc.protocol,
                src_prefix,
                dst_prefix,
                src_ports: svc.src_ports.clone(),
                dst_ports: svc.dst_ports.clone(),
                icmp_type: svc.icmp_type,
                icmp_code: svc.icmp_code,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                ..line.clone()
            },
        );
        $list_ty {
            name: $acl.name.clone(),
            lines,
        }
    }};
}

/// Like [`expand_object_groups`], additionally hydrating FQDN / wildcard-FQDN
/// entries inside [`hier_config_ir::NetworkObjectGroup`]s using `resolutions`.
#[must_use]
pub fn expand_object_groups_with_resolutions(
    config: &NeutralConfig,
    acl: &IpAccessList,
    resolutions: Option<&RuntimeResolutions>,
) -> IpAccessList {
    expand_acl_og_impl!(Ipv4, IpAccessList, AclLine, config, acl, resolutions)
}

fn expand_acl_lines_family<F, B>(
    config: &NeutralConfig,
    lines: &[F::AclLine],
    resolutions: Option<&RuntimeResolutions>,
    og_refs: impl Fn(&F::AclLine) -> (Option<&str>, Option<&str>, Option<&str>),
    build_line: B,
) -> Vec<F::AclLine>
where
    F: IpFamily,
    F::AclLine: Clone,
    B: Fn(&F::AclLine, &ServiceObjectEntry, Option<F::IrPrefix>, Option<F::IrPrefix>) -> F::AclLine,
{
    let mut expanded_lines = Vec::with_capacity(lines.len());
    for line in lines {
        let (src_og, dst_og, service_og) = og_refs(line);
        if src_og.is_none() && dst_og.is_none() && service_og.is_none() {
            expanded_lines.push(line.clone());
            continue;
        }
        let resolve_addrs = |og: Option<&str>,
                             pfx: Option<F::IrPrefix>|
         -> Vec<Option<F::IrPrefix>> {
            match og {
                Some(name) => resolve_network_object_group_family::<F>(config, name, resolutions)
                    .into_iter()
                    .map(Some)
                    .collect(),
                None => vec![pfx],
            }
        };
        let srcs = resolve_addrs(src_og, F::line_src_prefix(line));
        let dsts = resolve_addrs(dst_og, F::line_dst_prefix(line));
        let services: Vec<ServiceObjectEntry> = match service_og {
            Some(group_name) => resolve_service_object_group(config, group_name),
            None => vec![ServiceObjectEntry {
                protocol: F::line_protocol(line),
                src_ports: F::line_src_ports(line).to_vec(),
                dst_ports: F::line_dst_ports(line).to_vec(),
                icmp_type: F::line_icmp_type(line),
                icmp_code: F::line_icmp_code(line),
            }],
        };
        for svc in &services {
            for &src_prefix in &srcs {
                for &dst_prefix in &dsts {
                    expanded_lines.push(build_line(line, svc, src_prefix, dst_prefix));
                }
            }
        }
    }
    expanded_lines
}

macro_rules! expand_acl_cow_impl {
    ($config:expr, $acl:expr, $expand_fn:ident) => {{
        let has_any_ref = $acl.lines.iter().any(|line| {
            line.src_object_group.is_some()
                || line.dst_object_group.is_some()
                || line.service_object_group.is_some()
        });
        if !has_any_ref {
            return Cow::Borrowed($acl);
        }
        Cow::Owned($expand_fn($config, $acl))
    }};
}

/// Returns a borrowed [`IpAccessList`] when no line references an object-group,
/// or expands object-group references into an owned [`IpAccessList`] otherwise.
#[must_use]
pub fn expand_object_groups_cow<'a>(
    config: &NeutralConfig,
    acl: &'a IpAccessList,
) -> Cow<'a, IpAccessList> {
    expand_acl_cow_impl!(config, acl, expand_object_groups)
}

/// Resolves a named [`hier_config_ir::NetworkObjectGroup`] recursively with
/// cycle detection, returning deduplicated IPv4 prefixes in deterministic order.
#[must_use]
pub fn resolve_network_object_group(config: &NeutralConfig, name: &str) -> Vec<IrIpv4Prefix> {
    resolve_network_object_group_v4_with_resolutions(config, name, None)
}

/// Resolves a named [`hier_config_ir::NetworkObjectGroup`] recursively with
/// cycle detection, hydrating any FQDN / wildcard-FQDN hostnames via `resolutions`
/// and returning deduplicated IPv4/IPv6 [`IrIpPrefix`] values.
#[must_use]
pub fn resolve_network_object_group_with_resolutions(
    config: &NeutralConfig,
    name: &str,
    resolutions: Option<&RuntimeResolutions>,
) -> Vec<IrIpPrefix> {
    let mut visiting = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    collect_network_group_ip(
        config,
        name,
        resolutions,
        &mut visiting,
        &mut seen,
        &mut out,
    );
    out
}

/// Resolves a named [`hier_config_ir::NetworkObjectGroup`] recursively into IPv4
/// prefixes, hydrating IPv4 FQDN resolutions from `resolutions`.
#[must_use]
pub fn resolve_network_object_group_v4_with_resolutions(
    config: &NeutralConfig,
    name: &str,
    resolutions: Option<&RuntimeResolutions>,
) -> Vec<IrIpv4Prefix> {
    resolve_network_object_group_family::<Ipv4>(config, name, resolutions)
}

fn resolve_network_object_group_family<F: IpFamily>(
    config: &NeutralConfig,
    name: &str,
    resolutions: Option<&RuntimeResolutions>,
) -> Vec<F::IrPrefix> {
    if let Some(base) = name.strip_prefix('!') {
        let pos = resolve_network_object_group_family::<F>(config, base, resolutions);
        return complement_prefixes::<F>(&pos);
    }
    resolve_network_object_group_with_resolutions(config, name, resolutions)
        .into_iter()
        .filter_map(F::unwrap_ir_ip_prefix)
        .collect()
}

fn complement_prefixes<F: IpFamily>(excluded: &[F::IrPrefix]) -> Vec<F::IrPrefix> {
    fn subtract<F: IpFamily>(
        cur_net: F::Bits,
        cur_len: u8,
        excl: &[F::IrPrefix],
        out: &mut Vec<F::IrPrefix>,
    ) {
        let cur_hi = F::prefix_hi_bits(cur_net, cur_len);
        let mut covered = false;
        let mut overlaps = false;
        for &p in excl {
            let p_lo = F::ir_prefix_to_bits(p);
            let p_hi = F::prefix_hi_bits(p_lo, F::ir_prefix_len(p));
            if p_lo <= cur_net && cur_hi <= p_hi {
                covered = true;
                break;
            }
            if p_lo <= cur_hi && cur_net <= p_hi {
                overlaps = true;
            }
        }
        if covered {
            return;
        }
        if !overlaps || cur_len == F::BITS {
            if let Some(pfx) = F::ir_prefix_from_bits(cur_net, cur_len) {
                out.push(pfx);
            }
            return;
        }
        let next_len = cur_len + 1;
        subtract::<F>(cur_net, next_len, excl, out);
        subtract::<F>(F::set_bit(cur_net, cur_len), next_len, excl, out);
    }
    let mut out = Vec::new();
    subtract::<F>(F::zero_bits(), 0, excluded, &mut out);
    out
}

/// Cycle-safely expands all `src_object_group`, `dst_object_group`, and
/// `service_object_group` references in an IPv6 [`Ipv6AccessList`] against `config`.
#[must_use]
pub fn expand_ipv6_object_groups(config: &NeutralConfig, acl: &Ipv6AccessList) -> Ipv6AccessList {
    expand_ipv6_object_groups_with_resolutions(config, acl, None)
}

/// Like [`expand_ipv6_object_groups`], additionally hydrating IPv6 FQDN
/// resolutions from `resolutions`.
#[must_use]
pub fn expand_ipv6_object_groups_with_resolutions(
    config: &NeutralConfig,
    acl: &Ipv6AccessList,
    resolutions: Option<&RuntimeResolutions>,
) -> Ipv6AccessList {
    expand_acl_og_impl!(Ipv6, Ipv6AccessList, Ipv6AclLine, config, acl, resolutions)
}

/// Returns a borrowed [`Ipv6AccessList`] when no line references an object-group,
/// or expands object-group references into an owned [`Ipv6AccessList`] otherwise.
#[must_use]
pub fn expand_ipv6_object_groups_cow<'a>(
    config: &NeutralConfig,
    acl: &'a Ipv6AccessList,
) -> Cow<'a, Ipv6AccessList> {
    expand_acl_cow_impl!(config, acl, expand_ipv6_object_groups)
}

/// Resolves a named [`hier_config_ir::NetworkObjectGroup`] recursively into IPv6
/// prefixes, hydrating IPv6 FQDN resolutions from `resolutions`.
#[must_use]
pub fn resolve_network_object_group_v6_with_resolutions(
    config: &NeutralConfig,
    name: &str,
    resolutions: Option<&RuntimeResolutions>,
) -> Vec<IrIpv6Prefix> {
    resolve_network_object_group_family::<Ipv6>(config, name, resolutions)
}

fn collect_network_group_ip<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    resolutions: Option<&RuntimeResolutions>,
    visiting: &mut BTreeSet<&'a str>,
    seen: &mut BTreeSet<IrIpPrefix>,
    out: &mut Vec<IrIpPrefix>,
) {
    if !visiting.insert(name) {
        return;
    }
    if let Some(group) = config
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get(name))
    {
        let mut push = |p: IrIpPrefix| {
            if seen.insert(p) {
                out.push(p);
            }
        };
        for prefix in group.prefixes() {
            push(IrIpPrefix::V4(prefix.canonical()));
        }
        for &prefix in group.ipv6_prefixes() {
            push(IrIpPrefix::V6(prefix.canonical()));
        }
        if let Some(res) = resolutions {
            for fqdn in group.fqdns() {
                for &pfx in res.resolve_fqdn(fqdn).into_iter().flatten() {
                    push(pfx);
                }
            }
        }
        for nested in group.nested_groups() {
            collect_network_group_ip(config, nested, resolutions, visiting, seen, out);
        }
    }
    visiting.remove(name);
}

/// Resolves a named [`hier_config_ir::ServiceObjectGroup`] recursively with
/// cycle detection, returning deduplicated [`ServiceObjectEntry`] values.
#[must_use]
pub fn resolve_service_object_group(config: &NeutralConfig, name: &str) -> Vec<ServiceObjectEntry> {
    let mut visiting = BTreeSet::new();
    let mut out = Vec::new();
    collect_service_group(config, name, &mut visiting, &mut out);
    out
}

fn collect_service_group<'a>(
    config: &'a NeutralConfig,
    name: &'a str,
    visiting: &mut BTreeSet<&'a str>,
    out: &mut Vec<ServiceObjectEntry>,
) {
    if !visiting.insert(name) {
        return;
    }
    if let Some(group) = config
        .security
        .as_deref()
        .and_then(|s| s.service_object_groups.get(name))
    {
        for entry in &group.entries {
            if !out.contains(entry) {
                out.push(entry.clone());
            }
        }
        for nested in &group.nested_groups {
            collect_service_group(config, nested, visiting, out);
        }
    }
    visiting.remove(name);
}
