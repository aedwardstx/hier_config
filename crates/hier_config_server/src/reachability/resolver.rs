//! Smart Endpoint Auto-Resolver (`resolve_endpoint_spec`) mapping IPs, CIDRs,
//! VRRP/HSRP/LB VIPs, `fe80::%iface@node` link-locals, `node[iface]`, `@vrf(...)`,
//! `role:...`, hostnames, globs, and regexes into concrete `StartLocation`s and
//! destination `HeaderConstraint`s with VRF & link-local ambiguity diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use hier_config_control_plane::is_ipv6_link_local;
use hier_config_dataplane::StartLocation;
use hier_config_forwarding::firewall::interface_security_zone;
use hier_config_ir::{DEFAULT_VRF, FhrpProtocol, IpPrefix, NeutralInterface, SwitchportMode};
use hier_config_symbolic::{
    IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
};
use hier_config_topology::{
    NetworkSnapshot, deterministic_link_local_ipv6, resolve_fhrp_active_owners,
};

use super::{
    ResolveEndpointRequest, ResolveEndpointResponse, ResolvedBgpPeerDto, ResolvedEndpointAnchor,
};
use crate::datasets::LoadedDataset;
use crate::error::ServerError;
use crate::questions::expand_node_patterns;

/// Resolves an endpoint specifier against `dataset` (using `snapshot_override` if already
/// materialized, or demand-hydrating only the matching seed devices on large lazy repos).
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if the specifier is empty or hydration fails.
#[allow(clippy::too_many_lines)]
pub fn resolve_endpoint_spec(
    dataset: &LoadedDataset,
    snapshot_override: Option<&NetworkSnapshot>,
    req: &ResolveEndpointRequest,
) -> Result<ResolveEndpointResponse, ServerError> {
    let raw_spec = req.spec.trim();
    if raw_spec.is_empty() {
        return Err(ServerError::BadRequest(
            "endpoint 'spec' must not be empty".to_string(),
        ));
    }

    let is_dst = req
        .role
        .as_deref()
        .is_some_and(|r| r.eq_ignore_ascii_case("dst"));
    let (core_spec, extracted_vrf) = split_vrf_qualifier(raw_spec);
    let explicit_vrf = req
        .vrf
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(extracted_vrf);

    // Choose or build a minimally hydrated snapshot for resolution.
    let mut seed_truncation_note: Option<String> = None;
    let owned_snap: Option<Arc<NetworkSnapshot>>;
    let snap: &NetworkSnapshot = if let Some(s) = snapshot_override {
        s
    } else if dataset.is_large_lazy_fleet() {
        const MAX_LAZY_RESOLVE_SEEDS: usize = 32;
        let mut seeds = collect_lazy_resolution_seeds(dataset, &core_spec, explicit_vrf.as_deref());
        if seeds.len() > MAX_LAZY_RESOLVE_SEEDS {
            let total_matched = seeds.len();
            seeds.truncate(MAX_LAZY_RESOLVE_SEEDS);
            seed_truncation_note = Some(format!(
                "Matched {total_matched} devices; resolved first {MAX_LAZY_RESOLVE_SEEDS} anchors — narrow with a hostname prefix, site, or CIDR"
            ));
        }
        let scoped = dataset.build_scoped_snapshot(&seeds)?;
        owned_snap = Some(Arc::new(scoped));
        owned_snap
            .as_deref()
            .ok_or_else(|| ServerError::Internal("missing scoped snapshot".to_string()))?
    } else {
        owned_snap = Some(dataset.snapshot()?);
        owned_snap
            .as_deref()
            .ok_or_else(|| ServerError::Internal("missing snapshot".to_string()))?
    };

    let mut resp = ResolveEndpointResponse {
        spec: req.spec.clone(),
        ..ResolveEndpointResponse::default()
    };
    if let Some(note) = seed_truncation_note {
        resp.ambiguities.push(note);
    }

    // Case 0: Pure `@vrf(NAME)` / `@vrf:NAME` (empty core_spec with explicit_vrf).
    if core_spec.is_empty()
        && let Some(vrf_name) = explicit_vrf.as_deref()
    {
        resolve_pure_vrf(snap, vrf_name, is_dst, &mut resp);
        finalize_response(dataset, snap, &mut resp);
        return Ok(resp);
    }

    // Case 1: Scoped IPv6 link-local `fe80::1%Ethernet1@rtr1`, `fe80::1%Ethernet1`, or `fe80::1@rtr1`.
    if let Some((ll_ip, ll_iface, ll_node)) = parse_scoped_link_local(&core_spec) {
        resolve_link_local(
            snap,
            ll_ip,
            ll_iface.as_deref(),
            ll_node.as_deref(),
            explicit_vrf.as_deref(),
            is_dst,
            &mut resp,
        );
        finalize_response(dataset, snap, &mut resp);
        return Ok(resp);
    }

    // Case 2: Concrete IPv4 or IPv6 address.
    if let Ok(ip) = core_spec.parse::<IpAddr>() {
        if let IpAddr::V6(v6) = ip
            && is_ipv6_link_local(v6)
        {
            resolve_link_local(
                snap,
                v6,
                None,
                None,
                explicit_vrf.as_deref(),
                is_dst,
                &mut resp,
            );
            finalize_response(dataset, snap, &mut resp);
            return Ok(resp);
        }
        resolve_concrete_ip(snap, ip, explicit_vrf.as_deref(), is_dst, &mut resp);
        finalize_response(dataset, snap, &mut resp);
        return Ok(resp);
    }

    // Case 3: IPv4 or IPv6 CIDR prefix (`10.42.10.0/24`, `2001:db8:42::/64`).
    if let Ok(prefix) = core_spec.parse::<IpPrefix>() {
        resolve_cidr_prefix(snap, prefix, explicit_vrf.as_deref(), is_dst, &mut resp);
        finalize_response(dataset, snap, &mut resp);
        return Ok(resp);
    }

    // Case 4: `role:<role>` selector (e.g. `role:firewall`).
    if let Some(role_name) = core_spec
        .strip_prefix("role:")
        .or_else(|| core_spec.strip_prefix("@role:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let matched = match_role_devices(dataset, snap, role_name);
        resolve_device_list(snap, &matched, explicit_vrf.as_deref(), is_dst, &mut resp);
        finalize_response(dataset, snap, &mut resp);
        return Ok(resp);
    }

    // Case 5: `node[iface]` interface-scoped selector (supports node globs like `leaf-*[Ethernet1]`).
    if let Some((node_pat, iface_part)) = parse_node_bracket_iface(&core_spec) {
        resolve_node_interface(
            snap,
            &node_pat,
            &iface_part,
            explicit_vrf.as_deref(),
            is_dst,
            &mut resp,
        );
        finalize_response(dataset, snap, &mut resp);
        return Ok(resp);
    }

    // Case 6: Device / host name, comma-separated list, glob (`ln-13-*`), or regex (`^ln-pci-.*`).
    let mut matched_nodes = expand_node_patterns(snap, std::slice::from_ref(&core_spec));
    matched_nodes.retain(|n| snap.device(n).is_some() || snap.host(n).is_some());
    if matched_nodes.is_empty() {
        // Also check host names via glob/case-insensitive match.
        let host_keys: Vec<String> = snap.hosts().keys().cloned().collect();
        let mut hset = BTreeSet::new();
        crate::questions::match_single_node_token(&host_keys, &core_spec, &mut hset);
        matched_nodes.extend(hset);
    }
    if matched_nodes.is_empty() {
        resp.ambiguities.push(format!(
            "No device, host, IP, or subnet matched '{}'",
            req.spec
        ));
    } else {
        resolve_device_list(
            snap,
            &matched_nodes,
            explicit_vrf.as_deref(),
            is_dst,
            &mut resp,
        );
    }

    finalize_response(dataset, snap, &mut resp);
    Ok(resp)
}

fn split_vrf_qualifier(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("@vrf(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return (String::new(), Some(rest.trim().to_string()));
    }
    if let Some(rest) = trimmed.strip_prefix("@vrf:") {
        return (String::new(), Some(rest.trim().to_string()));
    }
    if let Some(idx) = trimmed.rfind("@vrf(")
        && trimmed.ends_with(')')
    {
        let core = trimmed[..idx].trim().to_string();
        let vrf = trimmed[idx + 5..trimmed.len() - 1].trim().to_string();
        if !vrf.is_empty() {
            return (core, Some(vrf));
        }
    }
    if let Some((core, vrf)) = trimmed.rsplit_once("@vrf:") {
        let v = vrf.trim();
        if !v.is_empty() {
            return (core.trim().to_string(), Some(v.to_string()));
        }
    }
    (trimmed.to_string(), None)
}

fn parse_scoped_link_local(spec: &str) -> Option<(Ipv6Addr, Option<String>, Option<String>)> {
    if !(spec.contains('%') || spec.contains('@') && spec.to_ascii_lowercase().starts_with("fe80:"))
    {
        return None;
    }
    let (before_at, node_opt) = match spec.rsplit_once('@') {
        Some((l, r)) if !r.is_empty() => (l.trim(), Some(r.trim().to_string())),
        _ => (spec.trim(), None),
    };
    let (ip_str, iface_opt) = match before_at.split_once('%') {
        Some((addr_part, iface_part)) => (
            addr_part.trim(),
            (!iface_part.trim().is_empty()).then(|| iface_part.trim().to_string()),
        ),
        None => (before_at, None),
    };
    let v6 = ip_str.parse::<Ipv6Addr>().ok()?;
    Some((v6, iface_opt, node_opt))
}

fn parse_node_bracket_iface(spec: &str) -> Option<(String, String)> {
    let open = spec.find('[')?;
    let close = spec.rfind(']')?;
    if close <= open + 1 || close + 1 != spec.len() {
        return None;
    }
    let node_part = spec[..open].trim();
    let inner = spec[open + 1..close].trim();
    if node_part.is_empty() || inner.is_empty() || inner.starts_with("vrf=") {
        return None;
    }
    Some((node_part.to_string(), inner.to_string()))
}

fn collect_lazy_resolution_seeds(
    dataset: &LoadedDataset,
    core_spec: &str,
    explicit_vrf: Option<&str>,
) -> Vec<String> {
    let mut seeds = BTreeSet::new();
    if core_spec.is_empty() {
        if let Some(vrf) = explicit_vrf {
            let skel = dataset.routing_skeleton();
            for (name, d) in &skel.devices {
                if d.vrfs.iter().any(|v| v == vrf) {
                    seeds.insert(name.clone());
                }
            }
        }
        return seeds.into_iter().collect();
    }
    if let Some((_, _, Some(node))) = parse_scoped_link_local(core_spec) {
        seeds.extend(dataset.match_device_names(&[node]));
        return dataset
            .expand_lazy_neighborhood_uncapped(&seeds.into_iter().collect::<Vec<_>>(), 1);
    }
    if core_spec.parse::<IpAddr>().is_ok() || core_spec.parse::<IpPrefix>().is_ok() {
        let matched = dataset.resolve_lazy_ip_or_prefix_seeds(core_spec);
        return dataset.expand_lazy_neighborhood_uncapped(&matched, 1);
    }
    if let Some(role_name) = core_spec
        .strip_prefix("role:")
        .or_else(|| core_spec.strip_prefix("@role:"))
    {
        let r = role_name.trim().to_ascii_lowercase();
        for s in dataset.lazy_device_summaries() {
            if s.role.eq_ignore_ascii_case(&r) {
                seeds.insert(s.id);
            }
        }
        return seeds.into_iter().collect();
    }
    let pat = parse_node_bracket_iface(core_spec).map_or_else(|| core_spec.to_string(), |(n, _)| n);
    let matched = dataset.match_device_names(std::slice::from_ref(&pat));
    if !matched.is_empty() {
        return matched;
    }
    dataset.match_devices_regex(&pat)
}

fn to_hs_host_prefix(ip: IpAddr) -> Option<HsIpPrefix> {
    match ip {
        IpAddr::V4(v4) => HsIpv4Prefix::new(v4, 32).ok().map(HsIpPrefix::V4),
        IpAddr::V6(v6) => HsIpv6Prefix::new(v6, 128).ok().map(HsIpPrefix::V6),
    }
}

fn to_hs_prefix(prefix: IpPrefix) -> Option<HsIpPrefix> {
    match prefix {
        IpPrefix::V4(v4) => HsIpv4Prefix::new(v4.network(), v4.prefix_len())
            .ok()
            .map(HsIpPrefix::V4),
        IpPrefix::V6(v6) => HsIpv6Prefix::new(v6.network(), v6.prefix_len())
            .ok()
            .map(HsIpPrefix::V6),
    }
}

fn iface_zone(snap: &NetworkSnapshot, node: &str, iface_name: &str) -> Option<String> {
    snap.device(node)
        .and_then(|d| interface_security_zone(&d.neutral, iface_name))
        .map(|z| z.name.clone())
}

fn collect_iface_addr_strings(iface: &NeutralInterface) -> (Vec<String>, Vec<String>) {
    let v4 = iface
        .ipv4_addresses()
        .iter()
        .map(|p| p.addr().to_string())
        .collect();
    let v6 = iface
        .ipv6_addresses()
        .iter()
        .map(|p| p.addr().to_string())
        .collect();
    (v4, v6)
}

#[allow(clippy::too_many_lines)]
fn resolve_link_local(
    snap: &NetworkSnapshot,
    ll_ip: Ipv6Addr,
    iface_filter: Option<&str>,
    node_filter: Option<&str>,
    vrf_filter: Option<&str>,
    is_dst: bool,
    resp: &mut ResolveEndpointResponse,
) {
    let mut matches: Vec<(String, String, String, Ipv6Addr)> = Vec::new();
    for (dev_name, dev) in snap.devices() {
        if node_filter.is_some_and(|nf| !dev_name.eq_ignore_ascii_case(nf)) {
            continue;
        }
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            if iface_filter.is_some_and(|iff| !iface.name.eq_ignore_ascii_case(iff)) {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
            if vrf_filter.is_some_and(|vf| vf != vrf) {
                continue;
            }
            let configured_ll = iface.ipv6_addresses().iter().find(|p| p.addr() == ll_ip);
            let synth_ll = deterministic_link_local_ipv6(dev_name, &iface.name);
            if configured_ll.is_some()
                || synth_ll == ll_ip
                || (iface_filter.is_some()
                    && node_filter.is_some()
                    && iface
                        .ipv6_addresses()
                        .iter()
                        .any(|p| is_ipv6_link_local(p.addr())))
            {
                matches.push((dev_name.clone(), iface.name.to_string(), vrf, ll_ip));
            }
        }
    }

    if iface_filter.is_none() {
        resp.ambiguities.push(format!(
            "IPv6 link-local address '{ll_ip}' lacks '%<interface>' zone scope (RFC 4007); use '{ll_ip}%Ethernet1@<node>' to disambiguate ({} candidate interface(s))",
            matches.len()
        ));
    }

    for (node, iface_name, vrf, addr) in matches {
        let zone = iface_zone(snap, &node, &iface_name);
        resp.resolved.push(ResolvedEndpointAnchor {
            node: node.clone(),
            vrf: Some(vrf),
            interface: Some(iface_name.clone()),
            ipv4: Vec::new(),
            ipv6: vec![addr.to_string()],
            zone,
            gateway_role: Some("link_local".to_string()),
        });
        if !is_dst {
            resp.start_locations
                .push(StartLocation::interface(node, iface_name));
        }
    }
    if let Some(hp) = HsIpv6Prefix::new(ll_ip, 128).ok().map(HsIpPrefix::V6) {
        resp.dst_headers.dst_prefixes.push(hp);
    }
}

fn anchor_for_ip(
    node: String,
    vrf: Option<String>,
    interface: Option<String>,
    ip: IpAddr,
    zone: Option<String>,
    gateway_role: &str,
) -> ResolvedEndpointAnchor {
    ResolvedEndpointAnchor {
        node,
        vrf,
        interface,
        ipv4: ip.is_ipv4().then(|| ip.to_string()).into_iter().collect(),
        ipv6: ip.is_ipv6().then(|| ip.to_string()).into_iter().collect(),
        zone,
        gateway_role: Some(gateway_role.to_string()),
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn resolve_concrete_ip(
    snap: &NetworkSnapshot,
    ip: IpAddr,
    vrf_filter: Option<&str>,
    is_dst: bool,
    resp: &mut ResolveEndpointResponse,
) {
    if let Some(hp) = to_hs_host_prefix(ip) {
        resp.dst_headers.dst_prefixes.push(hp);
    }

    // 1. Check end-hosts first.
    for (host_name, host) in snap.hosts() {
        if !host.enabled {
            continue;
        }
        let vrf = host.effective_vrf();
        if vrf_filter.is_some_and(|vf| vf != vrf) {
            continue;
        }
        let owns = match ip {
            IpAddr::V4(v4) => host.ipv4_addresses.iter().any(|p| p.addr() == v4),
            IpAddr::V6(v6) => host.ipv6_addresses.iter().any(|p| p.addr() == v6),
        };
        if owns {
            resp.resolved.push(anchor_for_ip(
                host_name.clone(),
                Some(vrf.to_string()),
                Some(host.interface.clone()),
                ip,
                None,
                "host",
            ));
            if !is_dst {
                resp.start_locations
                    .push(StartLocation::node_vrf(host_name.clone(), vrf));
            }
        }
    }

    // 2. Check VRRP / HSRP active virtual IPs & Load Balancer VirtualServer VIPs.
    let topo = snap.synthesize();
    let fhrp_owners = resolve_fhrp_active_owners(snap, &topo.layer2);
    for owner in &fhrp_owners {
        if owner.virtual_ip == ip && vrf_filter.is_none_or(|vf| vf == owner.vrf) {
            let role = match owner.protocol {
                FhrpProtocol::Vrrp => "vrrp_master",
                FhrpProtocol::Hsrp => "hsrp_active",
                FhrpProtocol::ActiveGateway => "active_gateway",
            };
            let zone = iface_zone(snap, &owner.active_node, &owner.active_interface);
            resp.resolved.push(anchor_for_ip(
                owner.active_node.clone(),
                Some(owner.vrf.clone()),
                Some(owner.active_interface.clone()),
                ip,
                zone,
                role,
            ));
            if !is_dst {
                resp.start_locations.push(StartLocation::interface(
                    owner.active_node.clone(),
                    owner.active_interface.clone(),
                ));
            }
        }
    }

    for (dev_name, dev) in snap.devices() {
        if let Some(svc) = &dev.neutral.services {
            for vs in svc.virtual_servers.values() {
                if vs.vip == ip {
                    let vrf = DEFAULT_VRF.to_string();
                    if vrf_filter.is_none_or(|vf| vf == vrf) {
                        resp.resolved.push(anchor_for_ip(
                            dev_name.clone(),
                            Some(vrf.clone()),
                            None,
                            ip,
                            None,
                            "anycast_vip",
                        ));
                        if !is_dst {
                            resp.start_locations
                                .push(StartLocation::node_vrf(dev_name.clone(), vrf));
                        }
                    }
                }
            }
        }
    }

    // 3. Check exact IP ownership across device interfaces (detecting multi-VRF ambiguity!).
    let mut exact_vrf_hits: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (dev_name, dev) in snap.devices() {
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled() || iface.bundle_id().is_some() {
                continue;
            }
            let owns = match ip {
                IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
                IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
            };
            if !owns {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
            if vrf_filter.is_some_and(|vf| vf != vrf) {
                continue;
            }
            exact_vrf_hits
                .entry(vrf.clone())
                .or_default()
                .push((dev_name.clone(), iface.name.to_string()));
            let zone = iface_zone(snap, dev_name, &iface.name);
            resp.resolved.push(anchor_for_ip(
                dev_name.clone(),
                Some(vrf.clone()),
                Some(iface.name.to_string()),
                ip,
                zone,
                "ip_owner",
            ));
            if !is_dst {
                resp.start_locations
                    .push(StartLocation::node_vrf(dev_name.clone(), vrf));
            }
        }
    }

    if vrf_filter.is_none() && exact_vrf_hits.len() > 1 {
        let detail = exact_vrf_hits
            .iter()
            .map(|(vrf, eps)| {
                let list = eps
                    .iter()
                    .map(|(d, i)| format!("{d}:{i}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("VRF '{vrf}' ({list})")
            })
            .collect::<Vec<_>>()
            .join("; ");
        resp.ambiguities.push(format!(
            "IP {ip} overlaps {} VRFs: {detail}. Append @vrf(NAME) to disambiguate.",
            exact_vrf_hits.len()
        ));
    }

    if !resp.resolved.is_empty() {
        return;
    }

    // 4. Connected Subnet Longest-Prefix Match (LPM) for client/subnet host IPs (e.g. 10.42.10.25).
    let mut best_plen: Option<u8> = None;
    let mut lpm_matches: Vec<(String, String, String, IpPrefix)> = Vec::new();
    for (dev_name, dev) in snap.devices() {
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled()
                || iface.bundle_id().is_some()
                || matches!(
                    iface.switchport_mode(),
                    Some(SwitchportMode::Access | SwitchportMode::Trunk)
                )
            {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
            if vrf_filter.is_some_and(|vf| vf != vrf) {
                continue;
            }
            match ip {
                IpAddr::V4(v4) => {
                    for p in iface.ipv4_addresses() {
                        if p.prefix_len() < 32 && v4_contains(*p, v4) {
                            update_lpm_best(
                                &mut best_plen,
                                &mut lpm_matches,
                                p.prefix_len(),
                                (
                                    dev_name.clone(),
                                    iface.name.to_string(),
                                    vrf.clone(),
                                    IpPrefix::V4(*p),
                                ),
                            );
                        }
                    }
                }
                IpAddr::V6(v6) => {
                    for p in iface.ipv6_addresses() {
                        if p.prefix_len() < 128 && v6_contains(*p, v6) {
                            update_lpm_best(
                                &mut best_plen,
                                &mut lpm_matches,
                                p.prefix_len(),
                                (
                                    dev_name.clone(),
                                    iface.name.to_string(),
                                    vrf.clone(),
                                    IpPrefix::V6(*p),
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    if !lpm_matches.is_empty() {
        // Check multi-VRF subnet overlap ambiguity.
        let mut lpm_vrfs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (d, i, v, _) in &lpm_matches {
            lpm_vrfs
                .entry(v.clone())
                .or_default()
                .push(format!("{d}:{i}"));
        }
        if vrf_filter.is_none() && lpm_vrfs.len() > 1 {
            let desc = lpm_vrfs
                .iter()
                .map(|(v, eps)| format!("VRF '{v}' ({})", eps.join(", ")))
                .collect::<Vec<_>>()
                .join("; ");
            resp.ambiguities.push(format!(
                "Subnet containing {ip} overlaps {} VRFs: {desc}. Append @vrf(NAME) to disambiguate.",
                lpm_vrfs.len()
            ));
        }

        // Prefer active FHRP gateway on that connected subnet if present!
        let active_fhrp_eps: BTreeSet<(String, String)> = fhrp_owners
            .iter()
            .map(|o| (o.active_node.clone(), o.active_interface.clone()))
            .collect();
        let has_active_fhrp_in_lpm = lpm_matches
            .iter()
            .any(|(d, i, _, _)| active_fhrp_eps.contains(&(d.clone(), i.clone())));

        for (dev_name, iface_name, vrf, _) in lpm_matches {
            let is_fhrp_active = active_fhrp_eps.contains(&(dev_name.clone(), iface_name.clone()));
            let zone = iface_zone(snap, &dev_name, &iface_name);
            resp.resolved.push(anchor_for_ip(
                dev_name.clone(),
                Some(vrf),
                Some(iface_name.clone()),
                ip,
                zone,
                "connected_gateway",
            ));
            if !is_dst && (!has_active_fhrp_in_lpm || is_fhrp_active) {
                resp.start_locations
                    .push(StartLocation::interface(dev_name, iface_name));
            }
        }
        return;
    }

    // 5. Unowned / external IP (e.g. Internet / WAN peer destination).
    if is_dst {
        resp.resolved.push(anchor_for_ip(
            ip.to_string(),
            vrf_filter.map(ToString::to_string),
            None,
            ip,
            None,
            "external_ip",
        ));
    } else {
        resp.ambiguities.push(format!(
            "Source IP {ip} is not owned by any modeled device/host or connected subnet in this snapshot"
        ));
    }
}

fn update_lpm_best<T>(best_plen: &mut Option<u8>, items: &mut Vec<T>, plen: u8, val: T) {
    match *best_plen {
        None => {
            *best_plen = Some(plen);
            items.push(val);
        }
        Some(cur) if plen > cur => {
            *best_plen = Some(plen);
            items.clear();
            items.push(val);
        }
        Some(cur) if plen == cur => items.push(val),
        Some(_) => {}
    }
}

const fn v4_contains(p: hier_config_ir::Ipv4Prefix, addr: std::net::Ipv4Addr) -> bool {
    let plen = p.prefix_len();
    let mask = if plen == 0 {
        0
    } else {
        u32::MAX << (32 - plen)
    };
    (addr.to_bits() & mask) == (p.network().to_bits() & mask)
}

const fn v6_contains(p: hier_config_ir::Ipv6Prefix, addr: Ipv6Addr) -> bool {
    let plen = p.prefix_len();
    let mask = if plen == 0 {
        0
    } else {
        u128::MAX << (128 - plen)
    };
    (addr.to_bits() & mask) == (p.network().to_bits() & mask)
}

#[allow(clippy::cognitive_complexity)]
fn resolve_cidr_prefix(
    snap: &NetworkSnapshot,
    target: IpPrefix,
    vrf_filter: Option<&str>,
    is_dst: bool,
    resp: &mut ResolveEndpointResponse,
) {
    if let Some(hp) = to_hs_prefix(target) {
        resp.dst_headers.dst_prefixes.push(hp);
    }
    let mut vrf_hits: BTreeSet<String> = BTreeSet::new();

    for (dev_name, dev) in snap.devices() {
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled()
                || iface.bundle_id().is_some()
                || matches!(
                    iface.switchport_mode(),
                    Some(SwitchportMode::Access | SwitchportMode::Trunk)
                )
            {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
            if vrf_filter.is_some_and(|vf| vf != vrf) {
                continue;
            }
            let matches = match target {
                IpPrefix::V4(tp) => iface
                    .ipv4_addresses()
                    .iter()
                    .any(|ip| v4_contains(tp, ip.addr()) || v4_contains(*ip, tp.addr())),
                IpPrefix::V6(tp) => iface
                    .ipv6_addresses()
                    .iter()
                    .any(|ip| v6_contains(tp, ip.addr()) || v6_contains(*ip, tp.addr())),
            };
            if matches {
                vrf_hits.insert(vrf.clone());
                let (v4, v6) = collect_iface_addr_strings(iface);
                let zone = iface_zone(snap, dev_name, &iface.name);
                resp.resolved.push(ResolvedEndpointAnchor {
                    node: dev_name.clone(),
                    vrf: Some(vrf),
                    interface: Some(iface.name.to_string()),
                    ipv4: v4,
                    ipv6: v6,
                    zone,
                    gateway_role: Some("subnet_gateway".to_string()),
                });
                if !is_dst {
                    resp.start_locations.push(StartLocation::interface(
                        dev_name.clone(),
                        iface.name.clone(),
                    ));
                }
            }
        }
    }

    if vrf_filter.is_none() && vrf_hits.len() > 1 {
        let vrfs: Vec<String> = vrf_hits.into_iter().collect();
        resp.ambiguities.push(format!(
            "Prefix {target} matches interfaces in multiple VRFs ({}); append @vrf(NAME) to disambiguate.",
            vrfs.join(", ")
        ));
    }

    if resp.resolved.is_empty() && is_dst {
        resp.resolved.push(ResolvedEndpointAnchor {
            node: target.to_string(),
            vrf: vrf_filter.map(ToString::to_string),
            interface: None,
            ipv4: if matches!(target, IpPrefix::V4(_)) {
                vec![target.to_string()]
            } else {
                Vec::new()
            },
            ipv6: if matches!(target, IpPrefix::V6(_)) {
                vec![target.to_string()]
            } else {
                Vec::new()
            },
            zone: None,
            gateway_role: Some("external_prefix".to_string()),
        });
    }
}

fn resolve_pure_vrf(
    snap: &NetworkSnapshot,
    vrf_name: &str,
    is_dst: bool,
    resp: &mut ResolveEndpointResponse,
) {
    let matched_devices: Vec<String> = snap
        .devices()
        .iter()
        .filter(|(_, d)| {
            (vrf_name == DEFAULT_VRF && !d.neutral.interfaces.is_empty())
                || d.neutral.vrfs.contains_key(vrf_name)
                || d.neutral
                    .interfaces
                    .values()
                    .any(|i| i.vrf().unwrap_or(DEFAULT_VRF) == vrf_name)
        })
        .map(|(n, _)| n.clone())
        .collect();
    if matched_devices.is_empty() {
        resp.ambiguities
            .push(format!("No devices found with VRF '{vrf_name}'"));
        return;
    }
    resolve_device_list(snap, &matched_devices, Some(vrf_name), is_dst, resp);
}

fn match_role_devices(dataset: &LoadedDataset, snap: &NetworkSnapshot, role: &str) -> Vec<String> {
    let target = role.trim().to_ascii_lowercase();
    let mut out = BTreeSet::new();
    for sum in dataset.lazy_device_summaries() {
        if sum.role.eq_ignore_ascii_case(&target) && snap.device(&sum.id).is_some() {
            out.insert(sum.id);
        }
    }
    for (name, dev) in snap.devices() {
        let lower = name.to_ascii_lowercase();
        let is_firewall = dev
            .neutral
            .security
            .as_ref()
            .is_some_and(|s| !s.security_zones.is_empty() || !s.zone_policies.is_empty())
            || ["fw", "asa", "pan", "fgt", "forti", "srx"]
                .iter()
                .any(|k| lower.contains(k));
        let is_load_balancer = dev
            .neutral
            .services
            .as_ref()
            .is_some_and(|s| !s.virtual_servers.is_empty())
            || lower.contains("lb");
        let is_switch = dev
            .neutral
            .switching
            .as_ref()
            .is_some_and(|s| !s.vlans.is_empty())
            || ["sw", "leaf", "access", "tor"]
                .iter()
                .any(|k| lower.contains(k));
        let matches = match target.as_str() {
            "firewall" | "fw" => is_firewall,
            "load_balancer" | "lb" => is_load_balancer,
            "switch" | "sw" => is_switch,
            "router" | "rtr" => !is_firewall && !is_load_balancer,
            _ => lower.contains(&target),
        };
        if matches {
            out.insert(name.clone());
        }
    }
    out.into_iter().collect()
}

fn resolve_node_interface(
    snap: &NetworkSnapshot,
    node_pat: &str,
    iface_pat: &str,
    vrf_filter: Option<&str>,
    is_dst: bool,
    resp: &mut ResolveEndpointResponse,
) {
    let mut nodes = expand_node_patterns(snap, &[node_pat.to_string()]);
    let host_keys: Vec<String> = snap.hosts().keys().cloned().collect();
    let mut hset = BTreeSet::new();
    crate::questions::match_single_node_token(&host_keys, node_pat, &mut hset);
    for h in hset {
        if !nodes.contains(&h) {
            nodes.push(h);
        }
    }
    for node in nodes {
        if let Some(dev) = snap.device(&node) {
            let iface_keys: Vec<String> = dev.neutral.interfaces.keys().cloned().collect();
            let mut matched_ifs = BTreeSet::new();
            crate::questions::match_single_node_token(&iface_keys, iface_pat, &mut matched_ifs);
            for if_name in matched_ifs {
                let Some(iface) = dev.neutral.interfaces.get(&if_name) else {
                    continue;
                };
                if !iface.is_enabled() {
                    continue;
                }
                let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
                if vrf_filter.is_some_and(|vf| vf != vrf) {
                    continue;
                }
                let (v4, v6) = collect_iface_addr_strings(iface);
                for p in iface.ipv4_addresses() {
                    if let Some(hp) = to_hs_host_prefix(IpAddr::V4(p.addr())) {
                        resp.dst_headers.dst_prefixes.push(hp);
                    }
                }
                for p in iface.ipv6_addresses() {
                    if let Some(hp) = to_hs_host_prefix(IpAddr::V6(p.addr())) {
                        resp.dst_headers.dst_prefixes.push(hp);
                    }
                }
                let zone = iface_zone(snap, &node, &if_name);
                resp.resolved.push(ResolvedEndpointAnchor {
                    node: node.clone(),
                    vrf: Some(vrf),
                    interface: Some(if_name.clone()),
                    ipv4: v4,
                    ipv6: v6,
                    zone,
                    gateway_role: Some("interface".to_string()),
                });
                if !is_dst {
                    resp.start_locations
                        .push(StartLocation::interface(node.clone(), if_name));
                }
            }
        } else if let Some(host) = snap.host(&node)
            && host.enabled
            && host.interface.eq_ignore_ascii_case(iface_pat)
        {
            resolve_single_host(host, vrf_filter, is_dst, resp);
        }
    }
    if resp.resolved.is_empty() {
        resp.ambiguities.push(format!(
            "No active interface matched '{node_pat}[{iface_pat}]'"
        ));
    }
}

fn resolve_single_host(
    host: &hier_config_topology::HostEndpoint,
    vrf_filter: Option<&str>,
    is_dst: bool,
    resp: &mut ResolveEndpointResponse,
) {
    let vrf = host.effective_vrf();
    if vrf_filter.is_some_and(|vf| vf != vrf) {
        return;
    }
    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    for p in &host.ipv4_addresses {
        v4s.push(p.addr().to_string());
        if let Some(hp) = to_hs_host_prefix(IpAddr::V4(p.addr())) {
            resp.dst_headers.dst_prefixes.push(hp);
        }
    }
    for p in &host.ipv6_addresses {
        v6s.push(p.addr().to_string());
        if let Some(hp) = to_hs_host_prefix(IpAddr::V6(p.addr())) {
            resp.dst_headers.dst_prefixes.push(hp);
        }
    }
    resp.resolved.push(ResolvedEndpointAnchor {
        node: host.name.clone(),
        vrf: Some(vrf.to_string()),
        interface: Some(host.interface.clone()),
        ipv4: v4s,
        ipv6: v6s,
        zone: None,
        gateway_role: Some("host".to_string()),
    });
    if !is_dst {
        resp.start_locations
            .push(StartLocation::node_vrf(host.name.clone(), vrf));
    }
}

#[allow(clippy::cognitive_complexity)]
fn resolve_device_list(
    snap: &NetworkSnapshot,
    names: &[String],
    vrf_filter: Option<&str>,
    is_dst: bool,
    resp: &mut ResolveEndpointResponse,
) {
    for name in names {
        if let Some(host) = snap.host(name)
            && host.enabled
        {
            resolve_single_host(host, vrf_filter, is_dst, resp);
            continue;
        }
        let Some(dev) = snap.device(name) else {
            continue;
        };
        let mut by_vrf: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
        // Sort interfaces with Loopback first so primary Loopback IPs appear first for representative selection!
        let mut sorted_ifaces: Vec<&NeutralInterface> = dev.neutral.interfaces.values().collect();
        sorted_ifaces.sort_by_key(|i| {
            let is_lo = hier_config_ir::is_loopback_interface_name(&i.name);
            (!is_lo, &i.name)
        });
        for iface in sorted_ifaces {
            if !iface.is_enabled() || iface.bundle_id().is_some() {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
            if vrf_filter.is_some_and(|vf| vf != vrf) {
                continue;
            }
            let entry = by_vrf.entry(vrf).or_default();
            for p in iface.ipv4_addresses() {
                let s = p.addr().to_string();
                if !entry.0.contains(&s) {
                    entry.0.push(s);
                }
                if let Some(hp) = to_hs_host_prefix(IpAddr::V4(p.addr())) {
                    resp.dst_headers.dst_prefixes.push(hp);
                }
            }
            for p in iface.ipv6_addresses() {
                if is_ipv6_link_local(p.addr()) {
                    continue;
                }
                let s = p.addr().to_string();
                if !entry.1.contains(&s) {
                    entry.1.push(s);
                }
                if let Some(hp) = to_hs_host_prefix(IpAddr::V6(p.addr())) {
                    resp.dst_headers.dst_prefixes.push(hp);
                }
            }
        }
        if by_vrf.is_empty() {
            let vrf = vrf_filter.unwrap_or(DEFAULT_VRF).to_string();
            by_vrf.insert(vrf, (Vec::new(), Vec::new()));
        }
        if vrf_filter.is_none() && by_vrf.len() > 1 && names.len() == 1 {
            let vrfs: Vec<String> = by_vrf.keys().cloned().collect();
            resp.ambiguities.push(format!(
                "Device '{name}' has active L3 interfaces in multiple VRFs ({}); append @vrf(NAME) to restrict.",
                vrfs.join(", ")
            ));
        }
        let mut ordered_vrfs: Vec<_> = by_vrf.into_iter().collect();
        ordered_vrfs.sort_by(|a, b| {
            (a.0 != DEFAULT_VRF)
                .cmp(&(b.0 != DEFAULT_VRF))
                .then_with(|| a.0.cmp(&b.0))
        });
        for (vrf, (v4s, v6s)) in ordered_vrfs {
            resp.resolved.push(ResolvedEndpointAnchor {
                node: name.clone(),
                vrf: Some(vrf.clone()),
                interface: None,
                ipv4: v4s,
                ipv6: v6s,
                zone: None,
                gateway_role: Some("device".to_string()),
            });
            if !is_dst {
                resp.start_locations
                    .push(StartLocation::node_vrf(name.clone(), vrf));
            }
        }
    }
}

fn finalize_response(
    dataset: &LoadedDataset,
    snap: &NetworkSnapshot,
    resp: &mut ResolveEndpointResponse,
) {
    // Deduplicate start_locations & dst_prefixes deterministically.
    let starts: BTreeSet<StartLocation> = resp.start_locations.drain(..).collect();
    resp.start_locations = starts.into_iter().collect();

    let dsts: BTreeSet<HsIpPrefix> = resp.dst_headers.dst_prefixes.drain(..).collect();
    resp.dst_headers.dst_prefixes = dsts.into_iter().collect();

    let has_v4 = resp.resolved.iter().any(|r| !r.ipv4.is_empty())
        || resp
            .dst_headers
            .dst_prefixes
            .iter()
            .any(|p| matches!(p, HsIpPrefix::V4(_)));
    let has_v6 = resp.resolved.iter().any(|r| !r.ipv6.is_empty())
        || resp
            .dst_headers
            .dst_prefixes
            .iter()
            .any(|p| matches!(p, HsIpPrefix::V6(_)));
    let mut fams = Vec::new();
    if has_v4 {
        fams.push("ipv4".to_string());
    }
    if has_v6 {
        fams.push("ipv6".to_string());
    }
    resp.ip_families = fams;

    // Auto-populate configured BGP peers when <= 8 unique devices matched.
    let unique_devs: BTreeSet<String> = resp
        .resolved
        .iter()
        .map(|r| r.node.clone())
        .filter(|n| snap.device(n).is_some())
        .collect();
    if !unique_devs.is_empty() && unique_devs.len() <= 8 {
        resp.bgp_peers = collect_configured_bgp_peers(dataset, snap, &unique_devs);
    }
}

fn collect_configured_bgp_peers(
    dataset: &LoadedDataset,
    snap: &NetworkSnapshot,
    dev_names: &BTreeSet<String>,
) -> Vec<ResolvedBgpPeerDto> {
    let mut ip_owner_index: BTreeMap<IpAddr, String> = BTreeMap::new();
    for (dname, d) in snap.devices() {
        for iface in d.neutral.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            for p in iface.ipv4_addresses() {
                ip_owner_index
                    .entry(IpAddr::V4(p.addr()))
                    .or_insert_with(|| dname.clone());
            }
            for p in iface.ipv6_addresses() {
                ip_owner_index
                    .entry(IpAddr::V6(p.addr()))
                    .or_insert_with(|| dname.clone());
            }
        }
    }

    let mut out = Vec::new();
    for name in dev_names {
        let Some(dev) = snap.device(name) else {
            continue;
        };
        for proc in &dev.neutral.routing.bgp_processes {
            let v6_set: BTreeSet<Ipv6Addr> =
                proc.ipv6_unicast.as_ref().map_or_else(BTreeSet::new, |u| {
                    u.activated_neighbors.iter().map(|n| n.peer_ip).collect()
                });
            for nbr in proc.neighbors.values() {
                if !nbr.is_enabled() {
                    continue;
                }
                let mut effective = nbr.clone();
                if let Some(pg_name) = &nbr.peer_group
                    && let Some(pg) = proc.peer_groups.get(pg_name)
                {
                    effective.apply_peer_group(pg);
                }
                let mut afs = Vec::new();
                match effective.peer_ip {
                    IpAddr::V4(_) => {
                        if effective.activated != Some(false) {
                            afs.push("ipv4_unicast".to_string());
                        }
                    }
                    IpAddr::V6(v6) => {
                        if v6_set.contains(&v6) || effective.activated != Some(false) {
                            afs.push("ipv6_unicast".to_string());
                        }
                    }
                }
                if effective.extended_nexthop {
                    afs.push("rfc8950_extended_nexthop".to_string());
                }
                let remote_node = ip_owner_index.get(&effective.peer_ip).cloned().or_else(|| {
                    if dataset.is_large_lazy_fleet() {
                        dataset
                            .routing_skeleton()
                            .ip_to_devices
                            .get(&effective.peer_ip)
                            .and_then(|v| v.first().cloned())
                    } else {
                        None
                    }
                });
                out.push(ResolvedBgpPeerDto {
                    peer_ip: effective.peer_ip.to_string(),
                    remote_node,
                    remote_as: effective.remote_as,
                    local_as: Some(effective.local_as.unwrap_or(proc.local_as)),
                    vrf: Some(proc.vrf.clone()),
                    address_families: afs,
                    ebgp_multihop: effective.ebgp_multihop,
                    update_source: effective.update_source.clone(),
                });
            }
        }
    }
    out
}
