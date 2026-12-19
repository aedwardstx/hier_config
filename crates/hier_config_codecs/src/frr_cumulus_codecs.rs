//! FRR, Cumulus Linux (NCLU & concatenated `frr.conf`), and `SONiC`
//! (`config_db.json`) configuration codecs.
//!
//! Lowers all three open-NOS configuration dialects into [`NeutralConfig`]:
//!
//! 1. **Cumulus NCLU** (`net add hostname`, `net add interface ...`,
//!    `net add bond ...`, `net add bgp ...`, `net add routing route ...`).
//! 2. **FRR / Cumulus concatenated** (`hostname`, `interface`, `ip route`,
//!    `router bgp`, `router ospf`).
//! 3. **`SONiC` `config_db.json`** (`DEVICE_METADATA`, `INTERFACE`,
//!    `LOOPBACK_INTERFACE`, `VLAN`, `VLAN_INTERFACE`, `BGP_NEIGHBOR`,
//!    `STATIC_ROUTE`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::evpn::{MlagDomain, VxlanVniConfig};
use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::routing::{
    BgpAggregate, BgpNeighbor, BgpPeerGroup, BgpProcess, CommunityList, CommunityListEntry,
    OspfArea, OspfNetwork, OspfProcess,
};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralInterface, NeutralVlan, NeutralVrf, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef,
};

/// Parses a Cumulus NCLU, FRR (`frr.conf`), or `SONiC` `config_db.json`
/// configuration into a [`NeutralConfig`].
#[must_use]
pub fn parse_frr_cumulus_sonic_config(input: &str) -> NeutralConfig {
    let trimmed = input.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        return parse_sonic_config_db(&val);
    }
    if trimmed
        .lines()
        .any(|l| l.trim_start().starts_with("net add "))
    {
        let mut cfg = parse_cumulus_nclu(trimmed);
        crate::multicast_codecs::lower_nclu_multicast_lines(trimmed, &mut cfg);
        return cfg;
    }
    let mut cfg = parse_frr_conf(trimmed);
    crate::multicast_codecs::lower_frr_multicast_lines(trimmed, &mut cfg);
    cfg
}

#[derive(Default)]
struct NcluVxlanInfo {
    vni: Option<u32>,
    vlan: Option<u16>,
    vtep_ip: Option<IpAddr>,
}

/// Upserts a static route into `model.routing.static_routes`, deduplicating by
/// `(vrf, prefix, next_hop)` so that a later line overwrites the earlier
/// administrative distance (FRR / Cumulus semantics).
fn upsert_static_route(model: &mut NeutralConfig, route: StaticRoute) {
    if let Some(existing) =
        model.routing.static_routes.iter_mut().find(|r| {
            r.vrf == route.vrf && r.prefix == route.prefix && r.next_hop == route.next_hop
        })
    {
        existing.admin_distance = route.admin_distance;
        existing.tag = route.tag;
        existing.track_id = route.track_id;
    } else {
        model.routing.static_routes.push(route);
    }
}

/// Normalizes RFC 8326 `graceful-shutdown` well-known community name to canonical `"65535:0"`.
fn normalize_bgp_community(token: &str) -> String {
    let lower = token.trim().to_ascii_lowercase();
    match lower.as_str() {
        "graceful-shutdown" | "gshut" => "65535:0".to_string(),
        "no-export" => "65535:65281".to_string(),
        "no-advertise" => "65535:65282".to_string(),
        "local-as" | "no-export-subconfed" => "65535:65283".to_string(),
        "no-peer" => "65535:65284".to_string(),
        _ => token.trim().to_string(),
    }
}

/// Expands Cumulus NCLU interface globs including dash-prefixed names:
/// - `"swp1-3"` -> `["swp1", "swp2", "swp3"]`
/// - `"a01-1-3"` -> `["a01-1", "a01-2", "a01-3"]`
/// - `"c01-3,5"` -> `["c01-3", "c01-5"]`
/// - `"c01-1-2,5"` -> `["c01-1", "c01-2", "c01-5"]`
/// - `"peerlink.4096"` -> `["peerlink.4096"]`
#[must_use]
pub fn expand_nclu_interface_glob(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut base_prefix = String::new();

    for (idx, part) in raw.split(',').enumerate() {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let expanded = if idx == 0 {
            let (pfx, items) = expand_single_glob_token(trimmed);
            base_prefix = pfx;
            items
        } else if !base_prefix.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit() || c == '-')
        {
            expand_numeric_continuation(&base_prefix, trimmed)
        } else {
            let (pfx, items) = expand_single_glob_token(trimmed);
            if !pfx.is_empty() {
                base_prefix = pfx;
            }
            items
        };
        out.extend(expanded);
    }

    if out.is_empty() && !raw.trim().is_empty() {
        out.push(raw.trim().to_string());
    }
    out
}

fn expand_single_glob_token(tok: &str) -> (String, Vec<String>) {
    // Check for `<prefix><start>-<end>` where `<end>` is all digits and `<prefix><start>` ends with digits.
    if let Some((left, right)) = tok.rsplit_once('-')
        && !right.is_empty()
        && right.chars().all(|c| c.is_ascii_digit())
    {
        let digit_start = left
            .rfind(|c: char| !c.is_ascii_digit())
            .map_or(0, |pos| pos + 1);
        let start_s = &left[digit_start..];
        let pfx = &left[..digit_start];
        let has_leading_zero = start_s.len() > 1 && start_s.starts_with('0');
        if !start_s.is_empty()
            && !has_leading_zero
            && let (Ok(start), Ok(end)) = (start_s.parse::<u32>(), right.parse::<u32>())
            && start <= end
            && end - start <= 1024
        {
            let items = (start..=end).map(|n| format!("{pfx}{n}")).collect();
            return (pfx.to_string(), items);
        }
    }
    // Single token: extract prefix before trailing digits for subsequent comma-separated items.
    let digit_start = tok
        .rfind(|c: char| !c.is_ascii_digit())
        .map_or(0, |pos| pos + 1);
    let pfx = if digit_start < tok.len() {
        tok[..digit_start].to_string()
    } else {
        String::new()
    };
    (pfx, vec![tok.to_string()])
}

fn expand_numeric_continuation(base_prefix: &str, part: &str) -> Vec<String> {
    if let Some((lo_s, hi_s)) = part.split_once('-')
        && let (Ok(lo), Ok(hi)) = (lo_s.parse::<u32>(), hi_s.parse::<u32>())
        && lo <= hi
        && hi - lo <= 1024
    {
        return (lo..=hi).map(|n| format!("{base_prefix}{n}")).collect();
    }
    vec![format!("{base_prefix}{part}")]
}

fn ensure_vrf(model: &mut NeutralConfig, vrf: &str) {
    if vrf != DEFAULT_VRF {
        model
            .vrfs
            .entry(vrf.to_string())
            .or_insert_with(|| NeutralVrf {
                name: vrf.to_string(),
                ..NeutralVrf::default()
            });
    }
}

fn ensure_interface<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut NeutralInterface {
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Interface, name));
    model
        .interfaces
        .entry(name.to_string())
        .or_insert_with(|| NeutralInterface::new(name))
}

fn ensure_mlag(model: &mut NeutralConfig) -> &mut MlagDomain {
    model
        .switching_mut()
        .mlag
        .get_or_insert_with(|| MlagDomain {
            domain_id: "clag".to_string(),
            ..MlagDomain::default()
        })
}

fn parse_evpn_es_id(raw: &str) -> Option<u32> {
    if let Ok(num) = raw.trim().parse::<u32>() {
        return Some(num);
    }
    // Support colon-separated hex ESI (e.g. `03:44:38:39:ff:00:01:00:00:01`):
    // fold the trailing 4 octets into a deterministic u32 local ES identifier.
    let bytes: Vec<u8> = raw
        .trim()
        .split(':')
        .filter_map(|h| u8::from_str_radix(h, 16).ok())
        .collect();
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0_u32;
    for &b in bytes.iter().rev().take(4).rev() {
        val = (val << 8) | u32::from(b);
    }
    Some(val)
}

fn apply_evpn_mh_attrs(ifname: &str, attrs: &[&str], model: &mut NeutralConfig) {
    ensure_interface(model, ifname);
    match attrs {
        ["es-sys-mac", mac, ..] => {
            ensure_mlag(model).domain_id = (*mac).to_string();
        }
        ["es-id", id_s, ..] => {
            if let Some(id) = parse_evpn_es_id(id_s) {
                ensure_mlag(model)
                    .member_lags
                    .insert(id, ifname.to_string());
            }
        }
        ["es-df-pref", pref_s, ..] => {
            let _ = ensure_mlag(model);
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Interface, ifname),
                context: format!("evpn mh es-df-pref {pref_s}"),
                line_text: None,
            });
        }
        ["uplink", ..] => {
            let mlag = ensure_mlag(model);
            if mlag.peer_link.is_none() {
                mlag.peer_link = Some(ifname.to_string());
            }
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Interface, ifname),
                context: "evpn mh uplink".to_string(),
                line_text: None,
            });
        }
        _ => {
            let _ = ensure_mlag(model);
        }
    }
}

fn record_interface_multicast_ref(
    ifname: &str,
    proto: &str,
    rest: &[&str],
    model: &mut NeutralConfig,
) {
    ensure_interface(model, ifname);
    let context = if rest.is_empty() {
        format!("ip {proto}")
    } else {
        format!("ip {proto} {}", rest.join(" "))
    };
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::Interface, ifname),
        context,
        line_text: None,
    });
}

fn parse_global_pim_tokens(toks: &[&str], model: &mut NeutralConfig) {
    match toks {
        ["rp", rp_ip, rest @ ..] => {
            if let Ok(ip) = rp_ip.parse::<IpAddr>() {
                let ctx = if rest.is_empty() {
                    format!("ip pim rp {ip}")
                } else {
                    format!("ip pim rp {ip} {}", rest.join(" "))
                };
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Interface, "lo"),
                    context: ctx,
                    line_text: None,
                });
            }
        }
        ["register-accept-list", acl, ..] => {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Ipv4Acl, *acl),
                context: format!("ip pim register-accept-list {acl}"),
                line_text: None,
            });
        }
        _ => {}
    }
}

/// Expands Cumulus NCLU comma-separated interface lists like `"vni10,4001"`
/// into `["vni10", "vni4001"]`.
fn expand_nclu_vxlan_names(raw: &str) -> Vec<String> {
    expand_nclu_interface_glob(raw)
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn parse_cumulus_nclu(input: &str) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    let mut vxlan_ifaces: BTreeMap<String, NcluVxlanInfo> = BTreeMap::new();
    let mut l3_vrf_vnis: BTreeMap<u32, String> = BTreeMap::new();

    for raw in input.lines() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("net add ") else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }

        match toks[0] {
            "hostname" if toks.len() >= 2 => {
                model.system.hostname = Some(toks[1].to_string());
            }
            "interface" if toks.len() >= 2 => {
                let ifnames = expand_nclu_interface_glob(toks[1]);
                for ifname in ifnames {
                    apply_nclu_interface_attrs(&ifname, &toks[2..], &mut model);
                }
            }
            "loopback" if toks.len() >= 3 && toks[1] == "lo" => {
                if toks.len() >= 5 && toks[2] == "ip" && toks[3] == "address" {
                    let iface = ensure_interface(&mut model, "lo");
                    if let Ok(pfx) = toks[4].parse::<Ipv4Prefix>()
                        && !iface.ipv4_addresses().contains(&pfx)
                    {
                        iface.l3_mut().ipv4_addresses.push(pfx);
                    }
                } else {
                    apply_nclu_interface_attrs("lo", &toks[2..], &mut model);
                }
            }
            "vlan" if toks.len() >= 2 => {
                if let Ok(vid) = toks[1].parse::<u16>() {
                    model
                        .switching_mut()
                        .vlans
                        .entry(vid)
                        .or_insert_with(|| NeutralVlan::new(vid));
                    let svi_name = format!("vlan{vid}");
                    if toks.len() >= 5 && toks[2] == "ip" && toks[3] == "address" {
                        let iface = ensure_interface(&mut model, &svi_name);
                        if let Ok(pfx) = toks[4].parse::<Ipv4Prefix>()
                            && !iface.ipv4_addresses().contains(&pfx)
                        {
                            iface.l3_mut().ipv4_addresses.push(pfx);
                        }
                    } else if toks.len() >= 4 && toks[2] == "vrf" {
                        let vrf = toks[3].to_string();
                        model.vrfs.entry(vrf.clone()).or_insert_with(|| NeutralVrf {
                            name: vrf.clone(),
                            ..NeutralVrf::default()
                        });
                        ensure_interface(&mut model, &svi_name).l3_mut().vrf = Some(vrf);
                    } else if toks.len() >= 3 && matches!(toks[2], "pim" | "igmp") {
                        apply_nclu_interface_attrs(&svi_name, &toks[2..], &mut model);
                    }
                }
            }
            "vrf" if toks.len() >= 2 => {
                let vrf = toks[1].to_string();
                model.vrfs.entry(vrf.clone()).or_insert_with(|| NeutralVrf {
                    name: vrf.clone(),
                    ..NeutralVrf::default()
                });
                if toks.len() >= 4
                    && toks[2] == "vni"
                    && let Ok(vni) = toks[3].parse::<u32>()
                {
                    l3_vrf_vnis.insert(vni, vrf);
                }
            }
            "vxlan" if toks.len() >= 5 => {
                let names = expand_nclu_vxlan_names(toks[1]);
                if toks[2] == "vxlan" && toks[3] == "id" {
                    if let Ok(vni) = toks[4].parse::<u32>() {
                        for name in names {
                            vxlan_ifaces.entry(name).or_default().vni = Some(vni);
                        }
                    }
                } else if toks[2] == "vxlan" && toks[3] == "local-tunnelip" {
                    if let Ok(ip) = toks[4].parse::<IpAddr>() {
                        for name in names {
                            vxlan_ifaces.entry(name).or_default().vtep_ip = Some(ip);
                        }
                    }
                } else if toks[2] == "bridge"
                    && toks[3] == "access"
                    && let Ok(vid) = toks[4].parse::<u16>()
                {
                    for name in names {
                        vxlan_ifaces.entry(name).or_default().vlan = Some(vid);
                    }
                }
            }
            "bond" if toks.len() >= 2 => {
                let lag = toks[1].to_string();
                ensure_interface(&mut model, &lag);
                if toks.len() >= 5 && toks[2] == "bond" && toks[3] == "slaves" {
                    for slave in expand_nclu_interface_glob(toks[4]) {
                        ensure_interface(&mut model, &slave).set_bundle_id(lag.clone());
                    }
                } else {
                    apply_nclu_interface_attrs(&lag, &toks[2..], &mut model);
                }
            }
            "routing" if toks.len() >= 4 && toks[1] == "route" => {
                if let (Ok(pfx), Ok(nh)) =
                    (toks[2].parse::<Ipv4Prefix>(), toks[3].parse::<Ipv4Addr>())
                {
                    let ad = toks.get(4).and_then(|s| s.parse::<u8>().ok());
                    upsert_static_route(
                        &mut model,
                        StaticRoute {
                            vrf: DEFAULT_VRF.to_string(),
                            prefix: IpPrefix::V4(pfx),
                            next_hop: StaticRouteNextHop::Ip {
                                address: IpAddr::V4(nh),
                            },
                            admin_distance: ad,
                            tag: None,
                            track_id: None,
                            as_path: Vec::new(),
                            color: None,
                            color2: None,
                            no_resolve: false,
                        },
                    );
                }
            }
            "bgp" => parse_nclu_bgp(&toks[1..], &mut model),
            "pim" => parse_global_pim_tokens(&toks[1..], &mut model),
            "evpn" if toks.len() >= 2 && toks[1] == "mh" => {
                let _ = ensure_mlag(&mut model);
            }
            _ => {}
        }
    }

    // Materialize L3 VRF VNIs first.
    for (vni, vrf) in &l3_vrf_vnis {
        model
            .overlays_mut()
            .vxlan_vnis
            .entry(*vni)
            .or_insert_with(|| VxlanVniConfig::l3(*vni, vrf.clone()));
    }
    // Merge VXLAN interface attributes (id, bridge access VLAN, local-tunnelip).
    for info in vxlan_ifaces.values() {
        let Some(vni) = info.vni else {
            continue;
        };
        let svi_vrf = info.vlan.and_then(|vid| {
            model
                .interfaces
                .get(&format!("vlan{vid}"))
                .and_then(|i| i.vrf().map(str::to_string))
        });
        let cfg = model
            .overlays_mut()
            .vxlan_vnis
            .entry(vni)
            .or_insert_with(|| {
                if let Some(vrf) = l3_vrf_vnis.get(&vni) {
                    VxlanVniConfig::l3(vni, vrf.clone())
                } else {
                    let mut c = VxlanVniConfig::l2(vni, info.vlan.unwrap_or(0));
                    if info.vlan.is_none() {
                        c.vlan = None;
                    }
                    c
                }
            });
        if let Some(vid) = info.vlan {
            cfg.vlan = Some(vid);
            if cfg.vrf.is_none()
                && let Some(svi_vrf) = svi_vrf
            {
                cfg.vrf = Some(svi_vrf);
            }
        }
        if let Some(ip) = info.vtep_ip {
            cfg.vtep_ip = Some(ip);
        }
    }

    for proc in &mut model.routing.bgp_processes {
        let groups = proc.peer_groups.clone();
        for nbr in proc.neighbors.values_mut() {
            if let Some(pg_name) = &nbr.peer_group
                && let Some(pg) = groups.get(pg_name)
            {
                nbr.apply_peer_group(pg);
            }
        }
    }

    model
}

fn apply_nclu_interface_attrs(ifname: &str, attrs: &[&str], model: &mut NeutralConfig) {
    ensure_interface(model, ifname);
    match attrs {
        ["ip", "address", cidr, ..] => {
            if let Ok(pfx) = cidr.parse::<Ipv4Prefix>() {
                let iface = ensure_interface(model, ifname);
                if !iface.ipv4_addresses().contains(&pfx) {
                    iface.l3_mut().ipv4_addresses.push(pfx);
                }
            } else if let Ok(pfx6) = cidr.parse::<Ipv6Prefix>() {
                let iface = ensure_interface(model, ifname);
                if !iface.ipv6_addresses().contains(&pfx6) {
                    iface.l3_mut().ipv6_addresses.push(pfx6);
                }
            }
        }
        ["vrf", vrf, ..] => {
            ensure_vrf(model, vrf);
            ensure_interface(model, ifname).l3_mut().vrf = Some((*vrf).to_string());
        }
        ["mtu", mtu_s, ..] => {
            if let Ok(mtu) = mtu_s.parse::<u32>() {
                ensure_interface(model, ifname).mtu = Some(mtu);
            }
        }
        ["link-speed" | "speed", mbps_s, ..] => {
            if let Ok(mbps) = mbps_s.parse::<u64>() {
                ensure_interface(model, ifname).bandwidth_kbps = Some(mbps.saturating_mul(1_000));
            }
        }
        ["bandwidth", kbps_s, ..] => {
            if let Ok(kbps) = kbps_s.parse::<u64>() {
                ensure_interface(model, ifname).bandwidth_kbps = Some(kbps);
            }
        }
        ["alias" | "description", rest @ ..] if !rest.is_empty() => {
            ensure_interface(model, ifname).set_description(rest.join(" "));
        }
        ["clag", rest @ ..] => {
            apply_nclu_clag_attrs(ifname, rest, model);
        }
        ["evpn", "mh", rest @ ..] => {
            apply_evpn_mh_attrs(ifname, rest, model);
        }
        ["bond", "lacp-bypass-allow", ..] | ["bond-lacp-bypass-allow", ..] => {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Interface, ifname),
                context: "bond-lacp-bypass-allow".to_string(),
                line_text: None,
            });
        }
        ["pim", rest @ ..] => {
            record_interface_multicast_ref(ifname, "pim", rest, model);
        }
        ["igmp", rest @ ..] => {
            record_interface_multicast_ref(ifname, "igmp", rest, model);
        }
        _ => {}
    }
}

fn apply_nclu_clag_attrs(ifname: &str, clag_attrs: &[&str], model: &mut NeutralConfig) {
    match clag_attrs {
        ["backup-ip", ip_s, rest @ ..] => {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                if rest.len() >= 2 && rest[0] == "vrf" {
                    ensure_vrf(model, rest[1]);
                }
                let mlag = ensure_mlag(model);
                if mlag.peer_address.is_none() {
                    mlag.peer_address = Some(ip);
                }
                if mlag.peer_link.is_none() {
                    mlag.peer_link = Some(ifname.to_string());
                }
                mlag.local_interface = Some(ifname.to_string());
            }
        }
        ["peer-ip", ip_s, ..] => {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                let mlag = ensure_mlag(model);
                mlag.peer_address = Some(ip);
                mlag.peer_link = Some(ifname.to_string());
            }
        }
        ["sys-mac", mac, ..] => {
            ensure_mlag(model).domain_id = (*mac).to_string();
        }
        ["id", id_s, ..] => {
            if let Ok(id) = id_s.parse::<u32>() {
                ensure_mlag(model)
                    .member_lags
                    .insert(id, ifname.to_string());
            }
        }
        _ => {}
    }
}

fn ensure_bgp_vrf<'a>(model: &'a mut NeutralConfig, vrf: &str, asn: u32) -> &'a mut BgpProcess {
    if let Some(pos) = model
        .routing
        .bgp_processes
        .iter()
        .position(|p| p.vrf == vrf)
    {
        if asn != 0 && model.routing.bgp_processes[pos].local_as == 0 {
            model.routing.bgp_processes[pos].local_as = asn;
        }
        return &mut model.routing.bgp_processes[pos];
    }
    let mut proc = BgpProcess::new(asn);
    proc.vrf = vrf.to_string();
    model.routing.bgp_processes.push(proc);
    let last = model.routing.bgp_processes.len() - 1;
    &mut model.routing.bgp_processes[last]
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn parse_nclu_bgp(toks: &[&str], model: &mut NeutralConfig) {
    if toks.is_empty() {
        return;
    }
    let (vrf, rest) = if toks[0] == "vrf" && toks.len() >= 2 {
        let v = toks[1];
        model
            .vrfs
            .entry(v.to_string())
            .or_insert_with(|| NeutralVrf {
                name: v.to_string(),
                ..NeutralVrf::default()
            });
        (v, &toks[2..])
    } else {
        (DEFAULT_VRF, toks)
    };
    if rest.is_empty() {
        return;
    }
    match rest[0] {
        "autonomous-system" if rest.len() >= 2 => {
            if let Ok(asn) = rest[1].parse::<u32>() {
                let proc = ensure_bgp_vrf(model, vrf, asn);
                proc.local_as = asn;
            }
        }
        "router-id" if rest.len() >= 2 => {
            if let Ok(rid) = rest[1].parse::<Ipv4Addr>() {
                let proc = ensure_bgp_vrf(model, vrf, 0);
                proc.router_id = Some(rid);
            }
        }
        "neighbor" if rest.len() >= 3 => {
            let target = rest[1];
            if rest[2] == "interface" {
                ensure_interface(model, target);
                if rest.len() >= 5 && rest[3] == "peer-group" {
                    let pg_name = rest[4];
                    let proc = ensure_bgp_vrf(model, vrf, 0);
                    proc.peer_groups
                        .entry(pg_name.to_string())
                        .or_insert_with(|| BgpPeerGroup::new(pg_name));
                    model.structure_references_mut().push(StructureRef {
                        target: StructureId::new(StructureKind::Interface, target),
                        context: format!("bgp neighbor {target} peer-group {pg_name}"),
                        line_text: None,
                    });
                }
            } else {
                let _ = ensure_bgp_vrf(model, vrf, 0);
                if let Some(bgp_idx) = model
                    .routing
                    .bgp_processes
                    .iter()
                    .position(|p| p.vrf == vrf)
                {
                    parse_frr_bgp_neighbor(bgp_idx, &rest[1..], model);
                }
            }
        }
        "network" if rest.len() >= 2 => {
            if let Ok(pfx) = rest[1].parse::<Ipv4Prefix>() {
                let proc = ensure_bgp_vrf(model, vrf, 0);
                let ip_pfx = IpPrefix::V4(pfx);
                if !proc.networks.contains(&ip_pfx) {
                    proc.networks.push(ip_pfx);
                }
            }
        }
        "ipv4" if rest.len() >= 4 && rest[1] == "unicast" && rest[2] == "network" => {
            if let Ok(pfx) = rest[3].parse::<Ipv4Prefix>() {
                let proc = ensure_bgp_vrf(model, vrf, 0);
                let ip_pfx = IpPrefix::V4(pfx);
                if !proc.networks.contains(&ip_pfx) {
                    proc.networks.push(ip_pfx);
                }
            }
        }
        "ipv4" if rest.len() >= 5 && rest[1] == "unicast" && rest[2] == "neighbor" => {
            let _ = ensure_bgp_vrf(model, vrf, 0);
            if let Some(bgp_idx) = model
                .routing
                .bgp_processes
                .iter()
                .position(|p| p.vrf == vrf)
            {
                parse_frr_bgp_neighbor(bgp_idx, &rest[3..], model);
            }
        }
        "l2vpn" if rest.len() >= 2 && rest[1] == "evpn" => {
            let proc = ensure_bgp_vrf(model, vrf, 0);
            parse_nclu_bgp_evpn(&rest[2..], proc);
        }
        _ => {}
    }
}

fn parse_nclu_bgp_evpn(rest: &[&str], proc: &mut BgpProcess) {
    match rest {
        ["neighbor", peer_s, "activate", ..] => {
            if let Ok(peer_ip) = peer_s.parse::<IpAddr>() {
                proc.neighbors
                    .entry(peer_ip)
                    .or_insert_with(|| BgpNeighbor::new(peer_ip));
            }
        }
        ["advertise", "ipv4", "unicast", ..] => {
            proc.redistribute_connected = true;
            proc.redistribute_static = true;
        }
        _ => {}
    }
}

fn parse_frr_conf(input: &str) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    parse_frr_conf_into(input, &mut model);
    model
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn parse_frr_conf_into(input: &str, model: &mut NeutralConfig) {
    enum Section {
        None,
        Interface(String),
        Vrf(String),
        Bgp(usize),
        Ospf(usize),
        Pim,
        RouteMap(String, usize),
    }

    let mut section = Section::None;
    let mut datacenter_defaults = false;
    let mut explicit_no_multipath_relax: Vec<usize> = Vec::new();
    let mut explicit_no_deterministic_med: Vec<usize> = Vec::new();

    let lines: Vec<&str> = input.lines().collect();
    crate::srv6_codecs::lower_frr_srv6_lines(&lines, model);

    for raw in input.lines() {
        let trimmed = raw.trim();
        let indented = raw.starts_with(' ') || raw.starts_with('\t');
        if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with('#') {
            if !indented && trimmed == "!" {
                section = Section::None;
            }
            continue;
        }
        if !indented {
            section = Section::None;
            if trimmed == "frr defaults datacenter" {
                datacenter_defaults = true;
            } else if trimmed == "frr defaults traditional" {
                datacenter_defaults = false;
            } else if let Some(rest) = trimmed.strip_prefix("hostname ") {
                if model.system.hostname.is_none() {
                    model.system.hostname = Some(rest.trim().to_string());
                }
            } else if let Some(rest) = trimmed
                .strip_prefix("auto ")
                .or_else(|| trimmed.strip_prefix("allow-hotplug "))
            {
                for tok in rest.split_whitespace() {
                    for ifname in expand_nclu_interface_glob(tok) {
                        ensure_interface(model, &ifname);
                    }
                }
            } else if let Some(rest) = trimmed
                .strip_prefix("interface ")
                .or_else(|| trimmed.strip_prefix("iface "))
            {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if let Some(&ifname) = toks.first() {
                    let iface = ensure_interface(model, ifname);
                    if toks.len() >= 3 && toks[1] == "vrf" {
                        let vrf = toks[2].to_string();
                        iface.l3_mut().vrf = Some(vrf.clone());
                        ensure_vrf(model, &vrf);
                    }
                    section = Section::Interface(ifname.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("vrf ") {
                let vrf_name = rest.split_whitespace().next().unwrap_or("").trim();
                if !vrf_name.is_empty() {
                    ensure_vrf(model, vrf_name);
                    section = Section::Vrf(vrf_name.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("ip route ") {
                parse_frr_static_route(rest, DEFAULT_VRF, model);
            } else if let Some(rest) = trimmed.strip_prefix("router bgp ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if let Some(Ok(asn)) = toks.first().map(|s| s.parse::<u32>()) {
                    let vrf = if toks.len() >= 3 && toks[1] == "vrf" {
                        ensure_vrf(model, toks[2]);
                        toks[2]
                    } else {
                        DEFAULT_VRF
                    };
                    let proc = ensure_bgp_vrf(model, vrf, asn);
                    if datacenter_defaults {
                        proc.multipath_relax = true;
                        proc.deterministic_med = true;
                    }
                    if let Some(idx) = model
                        .routing
                        .bgp_processes
                        .iter()
                        .position(|p| p.vrf == vrf)
                    {
                        section = Section::Bgp(idx);
                    }
                }
            } else if trimmed.starts_with("router ospf") {
                let ospf_toks: Vec<&str> = trimmed.split_whitespace().collect();
                let ospf_vrf = ospf_toks
                    .windows(2)
                    .find(|w| w[0] == "vrf")
                    .map_or(DEFAULT_VRF, |w| w[1]);
                if ospf_vrf != DEFAULT_VRF {
                    ensure_vrf(model, ospf_vrf);
                }
                let idx = model
                    .routing
                    .ospf_processes
                    .iter()
                    .position(|p| p.vrf == ospf_vrf)
                    .unwrap_or_else(|| {
                        let mut p = OspfProcess::new("1");
                        p.vrf = ospf_vrf.to_string();
                        model.routing.ospf_processes.push(p);
                        model.routing.ospf_processes.len() - 1
                    });
                section = Section::Ospf(idx);
            } else if trimmed == "router pim" || trimmed.starts_with("router pim ") {
                section = Section::Pim;
            } else if let Some(rest) = trimmed.strip_prefix("ip pim ") {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                parse_global_pim_tokens(&toks, model);
            } else if trimmed.starts_with("evpn mh") {
                let _ = ensure_mlag(model);
            } else if let Some(rest) = trimmed.strip_prefix("ip prefix-list ") {
                parse_frr_prefix_list(rest, model);
            } else if let Some(rest) = trimmed.strip_prefix("route-map ") {
                if let Some((rm_name, stmt_idx)) = parse_frr_route_map_header(rest, model) {
                    section = Section::RouteMap(rm_name, stmt_idx);
                }
            } else if let Some(rest) = trimmed
                .strip_prefix("bgp community-list ")
                .or_else(|| trimmed.strip_prefix("ip community-list "))
            {
                parse_frr_community_list(rest, model);
            }
            continue;
        }

        match &section {
            Section::Interface(ifname) => {
                let ifname_owned = ifname.clone();
                parse_frr_interface_line(&ifname_owned, trimmed, model);
            }
            Section::Vrf(vrf_name) => {
                let vrf_owned = vrf_name.clone();
                if let Some(rest) = trimmed.strip_prefix("ip route ") {
                    parse_frr_static_route(rest, &vrf_owned, model);
                } else if trimmed == "exit-vrf" {
                    section = Section::None;
                }
            }
            Section::Bgp(idx) => {
                let bgp_idx = *idx;
                parse_frr_bgp_line(
                    bgp_idx,
                    trimmed,
                    model,
                    &mut explicit_no_multipath_relax,
                    &mut explicit_no_deterministic_med,
                );
            }
            Section::Ospf(idx) => {
                parse_frr_ospf_line(*idx, trimmed, model);
            }
            Section::Pim => {
                let toks: Vec<&str> = trimmed.split_whitespace().collect();
                parse_global_pim_tokens(&toks, model);
            }
            Section::RouteMap(rm_name, stmt_idx) => {
                parse_frr_route_map_line(rm_name, *stmt_idx, trimmed, model);
            }
            Section::None => {}
        }
    }

    // Apply datacenter defaults & resolve peer-group inheritance on every BGP process.
    for (idx, proc) in model.routing.bgp_processes.iter_mut().enumerate() {
        if datacenter_defaults && !explicit_no_multipath_relax.contains(&idx) {
            proc.multipath_relax = true;
        }
        if datacenter_defaults && !explicit_no_deterministic_med.contains(&idx) {
            proc.deterministic_med = true;
        }
        let groups = proc.peer_groups.clone();
        for nbr in proc.neighbors.values_mut() {
            if let Some(pg_name) = &nbr.peer_group
                && let Some(pg) = groups.get(pg_name)
            {
                nbr.apply_peer_group(pg);
            }
        }
    }
}

fn parse_frr_static_route(rest: &str, default_vrf: &str, model: &mut NeutralConfig) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 2 {
        return;
    }
    let Ok(pfx) = toks[0].parse::<Ipv4Prefix>() else {
        return;
    };
    let mut vrf = default_vrf.to_string();
    let mut next_hop_addr: Option<IpAddr> = None;
    let mut next_hop_iface: Option<String> = None;
    let mut discard = false;
    let mut ad: Option<u8> = None;

    let mut i = 1;
    while i < toks.len() {
        match toks[i] {
            "vrf" => {
                if let Some(&v) = toks.get(i + 1) {
                    vrf = v.to_string();
                    ensure_vrf(model, v);
                }
                i += 2;
            }
            "blackhole" | "Null0" | "null0" | "reject" => {
                discard = true;
                i += 1;
            }
            "tag" => {
                i += 2;
            }
            tok => {
                if next_hop_addr.is_none()
                    && let Ok(ip) = tok.parse::<Ipv4Addr>()
                {
                    next_hop_addr = Some(IpAddr::V4(ip));
                } else if ad.is_none()
                    && let Ok(dist) = tok.parse::<u8>()
                {
                    ad = Some(dist);
                } else if next_hop_iface.is_none() {
                    next_hop_iface = Some(tok.to_string());
                }
                i += 1;
            }
        }
    }

    let next_hop = if discard {
        StaticRouteNextHop::Discard
    } else {
        match (next_hop_iface, next_hop_addr) {
            (Some(interface), Some(address)) => {
                StaticRouteNextHop::InterfaceAndIp { interface, address }
            }
            (None, Some(address)) => StaticRouteNextHop::Ip { address },
            (Some(interface), None) => StaticRouteNextHop::Interface { interface },
            (None, None) => return,
        }
    };

    upsert_static_route(
        model,
        StaticRoute {
            vrf,
            prefix: IpPrefix::V4(pfx),
            next_hop,
            admin_distance: ad,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        },
    );
}

#[allow(clippy::cognitive_complexity)]
fn parse_frr_interface_line(ifname: &str, trimmed: &str, model: &mut NeutralConfig) {
    if let Some(rest) = trimmed
        .strip_prefix("ip address ")
        .or_else(|| trimmed.strip_prefix("address "))
    {
        if let Some(tok) = rest.split_whitespace().next() {
            if let Ok(pfx) = tok.parse::<Ipv4Prefix>() {
                let iface = ensure_interface(model, ifname);
                if !iface.ipv4_addresses().contains(&pfx) {
                    iface.l3_mut().ipv4_addresses.push(pfx);
                }
            } else if let Ok(pfx6) = tok.parse::<Ipv6Prefix>() {
                let iface = ensure_interface(model, ifname);
                if !iface.ipv6_addresses().contains(&pfx6) {
                    iface.l3_mut().ipv6_addresses.push(pfx6);
                }
            }
        }
    } else if let Some(rest) = trimmed.strip_prefix("ipv6 address ") {
        if let Some(Ok(pfx6)) = rest.split_whitespace().next().map(str::parse::<Ipv6Prefix>) {
            let iface = ensure_interface(model, ifname);
            if !iface.ipv6_addresses().contains(&pfx6) {
                iface.l3_mut().ipv6_addresses.push(pfx6);
            }
        }
    } else if let Some(desc) = trimmed
        .strip_prefix("description ")
        .or_else(|| trimmed.strip_prefix("alias "))
    {
        ensure_interface(model, ifname).set_description(desc.trim());
    } else if let Some(mtu_s) = trimmed.strip_prefix("mtu ") {
        if let Ok(mtu) = mtu_s.trim().parse::<u32>() {
            ensure_interface(model, ifname).mtu = Some(mtu);
        }
    } else if let Some(speed_s) = trimmed
        .strip_prefix("link-speed ")
        .or_else(|| trimmed.strip_prefix("speed "))
    {
        if let Ok(mbps) = speed_s.trim().parse::<u64>() {
            ensure_interface(model, ifname).bandwidth_kbps = Some(mbps.saturating_mul(1_000));
        }
    } else if let Some(bw_s) = trimmed.strip_prefix("bandwidth ") {
        if let Ok(kbps) = bw_s.trim().parse::<u64>() {
            ensure_interface(model, ifname).bandwidth_kbps = Some(kbps);
        }
    } else if trimmed == "link-down yes" {
        ensure_interface(model, ifname).enabled = false;
    } else if trimmed == "link-down no" {
        ensure_interface(model, ifname).enabled = true;
    } else if let Some(vrf_s) = trimmed.strip_prefix("vrf ") {
        let vrf = vrf_s.trim();
        if !vrf.is_empty() {
            ensure_vrf(model, vrf);
            ensure_interface(model, ifname).l3_mut().vrf = Some(vrf.to_string());
        }
    } else if let Some(slaves) = trimmed.strip_prefix("bond-slaves ") {
        for tok in slaves.split_whitespace() {
            for slave in expand_nclu_interface_glob(tok) {
                ensure_interface(model, &slave).set_bundle_id(ifname.to_string());
            }
        }
    } else {
        parse_frr_interface_clag_and_misc(ifname, trimmed, model);
    }
}

fn parse_frr_interface_clag_and_misc(ifname: &str, trimmed: &str, model: &mut NeutralConfig) {
    if parse_frr_interface_clag(ifname, trimmed, model) {
        return;
    }
    if let Some(rest) = trimmed.strip_prefix("evpn mh ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        apply_evpn_mh_attrs(ifname, &toks, model);
    } else if trimmed.starts_with("bond-lacp-bypass-allow") {
        ensure_interface(model, ifname);
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Interface, ifname),
            context: "bond-lacp-bypass-allow".to_string(),
            line_text: None,
        });
    } else if trimmed == "ip pim" || trimmed.starts_with("ip pim ") {
        let rest_str = trimmed.strip_prefix("ip pim").unwrap_or("").trim();
        let rest: Vec<&str> = rest_str.split_whitespace().collect();
        record_interface_multicast_ref(ifname, "pim", &rest, model);
    } else if trimmed == "ip igmp" || trimmed.starts_with("ip igmp ") {
        let rest_str = trimmed.strip_prefix("ip igmp").unwrap_or("").trim();
        let rest: Vec<&str> = rest_str.split_whitespace().collect();
        record_interface_multicast_ref(ifname, "igmp", &rest, model);
    } else if let Some(rest) = trimmed.strip_prefix("ip ospf ") {
        parse_frr_interface_ospf_line(ifname, rest.trim(), model);
    } else if trimmed == "shutdown" {
        ensure_interface(model, ifname).enabled = false;
    } else if trimmed == "no shutdown" {
        ensure_interface(model, ifname).enabled = true;
    }
}

fn parse_frr_ospf_area_tok(tok: &str) -> Option<u32> {
    tok.parse::<u32>()
        .ok()
        .or_else(|| tok.parse::<Ipv4Addr>().ok().map(u32::from))
}

fn parse_frr_interface_ospf_line(ifname: &str, rest: &str, model: &mut NeutralConfig) {
    let vrf = model
        .interfaces
        .get(ifname)
        .and_then(|i| i.vrf().map(str::to_string))
        .unwrap_or_else(|| DEFAULT_VRF.to_string());
    let proc_idx = model
        .routing
        .ospf_processes
        .iter()
        .position(|p| p.vrf == vrf)
        .unwrap_or_else(|| {
            let mut p = OspfProcess::new("1");
            p.vrf.clone_from(&vrf);
            model.routing.ospf_processes.push(p);
            model.routing.ospf_processes.len() - 1
        });
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let Some(proc) = model.routing.ospf_processes.get_mut(proc_idx) else {
        return;
    };
    match toks.as_slice() {
        ["area", area_s, ..] => {
            if let Some(area) = parse_frr_ospf_area_tok(area_s) {
                proc.areas.entry(area).or_insert(OspfArea {
                    id: area,
                    stub: false,
                    nssa: false,
                });
                proc.interface_areas.insert(ifname.to_string(), area);
            }
        }
        ["cost", cost_s, ..] => {
            if let Ok(cost) = cost_s.parse::<u32>() {
                proc.interface_costs.insert(ifname.to_string(), cost);
            }
        }
        ["passive", ..] => {
            proc.passive_interfaces.insert(ifname.to_string());
        }
        ["network", "point-to-point", ..] => {
            proc.advanced_mut().ospf_network_type.insert(
                ifname.to_string(),
                hier_config_ir::OspfNetworkType::PointToPoint,
            );
        }
        _ => {}
    }
}

fn parse_frr_ospf_line(ospf_idx: usize, trimmed: &str, model: &mut NeutralConfig) {
    let toks: Vec<&str> = trimmed.split_whitespace().collect();
    let Some((pid, vrf)) = model
        .routing
        .ospf_processes
        .get(ospf_idx)
        .map(|p| (p.process_id.clone(), p.vrf.clone()))
    else {
        return;
    };
    match toks.as_slice() {
        ["ospf", "router-id", rid_s] | ["router-id", rid_s] => {
            if let Ok(rid) = rid_s.parse::<Ipv4Addr>()
                && let Some(proc) = model.routing.ospf_processes.get_mut(ospf_idx)
            {
                proc.router_id = Some(rid);
            }
        }
        ["passive-interface", ifname] if *ifname != "default" => {
            if let Some(proc) = model.routing.ospf_processes.get_mut(ospf_idx) {
                proc.passive_interfaces.insert((*ifname).to_string());
            }
        }
        ["network", pfx_s, "area", area_s, ..] => {
            if let (Ok(pfx), Some(area)) =
                (pfx_s.parse::<Ipv4Prefix>(), parse_frr_ospf_area_tok(area_s))
                && let Some(proc) = model.routing.ospf_processes.get_mut(ospf_idx)
            {
                proc.areas.entry(area).or_insert(OspfArea {
                    id: area,
                    stub: false,
                    nssa: false,
                });
                proc.networks.push(OspfNetwork { prefix: pfx, area });
            }
        }
        ["area", area_s, "range", pfx_s, tail @ ..] => {
            if let (Some(area), Ok(pfx)) =
                (parse_frr_ospf_area_tok(area_s), pfx_s.parse::<Ipv4Prefix>())
            {
                let not_advertise = tail.contains(&"not-advertise");
                let cost = tail
                    .windows(2)
                    .find(|w| w[0] == "cost")
                    .and_then(|w| w[1].parse::<u32>().ok());
                if let Some(proc) = model.routing.ospf_processes.get_mut(ospf_idx) {
                    proc.areas.entry(area).or_insert(OspfArea {
                        id: area,
                        stub: false,
                        nssa: false,
                    });
                    proc.advanced_mut()
                        .area_ranges
                        .push(hier_config_ir::vrf_leak::OspfAreaRange {
                            area_id: area,
                            prefix: pfx,
                            not_advertise,
                            cost,
                        });
                }
            }
        }
        ["max-metric", "router-lsa", tail @ ..] => {
            // In FRR:
            // - `max-metric router-lsa administrative` -> unconditional overload (transit 65535 + stub 65535 in FRR!)
            // - `max-metric router-lsa on-startup <sec>` / `on-shutdown <sec>` -> transient boot/shutdown timer ONLY, NOT steady-state!
            let is_transient = tail.contains(&"on-startup") || tail.contains(&"on-shutdown");
            if !is_transient && let Some(proc) = model.routing.ospf_processes.get_mut(ospf_idx) {
                let adv = proc.advanced_mut();
                adv.max_metric_router_lsa = true;
                if tail.contains(&"administrative") || tail.contains(&"include-stub") {
                    adv.max_metric_include_stub = true;
                }
            }
        }
        ["redistribute", src_proto, tail @ ..] => {
            parse_frr_ospf_redistribute(ospf_idx, &vrf, &pid, src_proto, tail, model);
        }
        _ => {}
    }
}

fn parse_frr_ospf_redistribute(
    ospf_idx: usize,
    vrf: &str,
    pid: &str,
    src_proto: &str,
    tail: &[&str],
    model: &mut NeutralConfig,
) {
    let rm = tail
        .windows(2)
        .find(|w| w[0] == "route-map")
        .map(|w| w[1].to_string());
    if let Some(proc) = model.routing.ospf_processes.get_mut(ospf_idx) {
        match src_proto {
            "connected" => proc.redistribute_connected = true,
            "static" => proc.redistribute_static = true,
            _ => {}
        }
    }
    let src_opt = match src_proto {
        "connected" => Some(hier_config_ir::OspfRedistributeSource::Connected),
        "static" => Some(hier_config_ir::OspfRedistributeSource::Static),
        "bgp" => Some(hier_config_ir::OspfRedistributeSource::Bgp),
        _ => None,
    };
    if let Some(src) = src_opt
        && let Some(proc) = model.routing.ospf_processes.get_mut(ospf_idx)
    {
        let pol = hier_config_ir::OspfRedistributePolicy {
            enabled: true,
            route_map: rm,
            ..Default::default()
        };
        let _ = (vrf, pid);
        proc.advanced_mut().redistribute_policies.insert(src, pol);
    }
}

fn parse_frr_interface_clag(ifname: &str, trimmed: &str, model: &mut NeutralConfig) -> bool {
    if let Some(rest) = trimmed.strip_prefix("clagd-backup-ip ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if let Some(Ok(ip)) = toks.first().map(|s| s.parse::<IpAddr>()) {
            if toks.len() >= 3 && toks[1] == "vrf" {
                ensure_vrf(model, toks[2]);
            }
            let mlag = ensure_mlag(model);
            if mlag.peer_address.is_none() {
                mlag.peer_address = Some(ip);
            }
            if mlag.peer_link.is_none() {
                mlag.peer_link = Some(ifname.to_string());
            }
            mlag.local_interface = Some(ifname.to_string());
        }
        true
    } else if let Some(rest) = trimmed.strip_prefix("clagd-peer-ip ") {
        if let Some(Ok(ip)) = rest.split_whitespace().next().map(str::parse::<IpAddr>) {
            let mlag = ensure_mlag(model);
            mlag.peer_address = Some(ip);
            mlag.peer_link = Some(ifname.to_string());
        }
        true
    } else if let Some(mac) = trimmed.strip_prefix("clagd-sys-mac ") {
        ensure_mlag(model).domain_id = mac.trim().to_string();
        true
    } else if let Some(id_s) = trimmed.strip_prefix("clag-id ") {
        if let Ok(id) = id_s.trim().parse::<u32>() {
            ensure_mlag(model)
                .member_lags
                .insert(id, ifname.to_string());
        }
        true
    } else {
        false
    }
}

fn parse_frr_bgp_bestpath_flag(
    bgp_idx: usize,
    trimmed: &str,
    model: &mut NeutralConfig,
    explicit_no_multipath_relax: &mut Vec<usize>,
    explicit_no_deterministic_med: &mut Vec<usize>,
) -> bool {
    match trimmed {
        "no bgp bestpath as-path multipath-relax" => {
            explicit_no_multipath_relax.push(bgp_idx);
            if let Some(proc) = model.routing.bgp_processes.get_mut(bgp_idx) {
                proc.multipath_relax = false;
            }
            true
        }
        "bgp bestpath as-path multipath-relax" => {
            if let Some(proc) = model.routing.bgp_processes.get_mut(bgp_idx) {
                proc.multipath_relax = true;
            }
            true
        }
        "no bgp deterministic-med" => {
            explicit_no_deterministic_med.push(bgp_idx);
            if let Some(proc) = model.routing.bgp_processes.get_mut(bgp_idx) {
                proc.deterministic_med = false;
            }
            true
        }
        "bgp deterministic-med" => {
            if let Some(proc) = model.routing.bgp_processes.get_mut(bgp_idx) {
                proc.deterministic_med = true;
            }
            true
        }
        "bgp always-compare-med" => {
            if let Some(proc) = model.routing.bgp_processes.get_mut(bgp_idx) {
                proc.always_compare_med = true;
            }
            true
        }
        "no bgp network import-check" => {
            if let Some(proc) = model.routing.bgp_processes.get_mut(bgp_idx) {
                proc.network_import_check_disabled = true;
            }
            true
        }
        "bgp graceful-shutdown" => {
            // RFC 8326: ensure a canonical GRACEFUL_SHUTDOWN policy tagging 65535:0 exists.
            let policy = model
                .policy_mut()
                .route_policies
                .entry("GRACEFUL_SHUTDOWN".to_string())
                .or_insert_with(|| RoutePolicy {
                    name: "GRACEFUL_SHUTDOWN".to_string(),
                    statements: Vec::new(),
                });
            if policy.statements.is_empty() {
                let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
                stmt.sequence = Some(10);
                stmt.add_communities.push("65535:0".to_string());
                stmt.set_local_preference = Some(0);
                policy.statements.push(stmt);
            }
            true
        }
        _ => false,
    }
}

fn parse_frr_bgp_line(
    bgp_idx: usize,
    trimmed: &str,
    model: &mut NeutralConfig,
    explicit_no_multipath_relax: &mut Vec<usize>,
    explicit_no_deterministic_med: &mut Vec<usize>,
) {
    let toks: Vec<&str> = trimmed.split_whitespace().collect();
    if toks.is_empty() {
        return;
    }
    if parse_frr_bgp_bestpath_flag(
        bgp_idx,
        trimmed,
        model,
        explicit_no_multipath_relax,
        explicit_no_deterministic_med,
    ) {
        return;
    }

    if toks[0] == "neighbor" && toks.len() >= 3 {
        parse_frr_bgp_neighbor(bgp_idx, &toks[1..], model);
        return;
    }

    let Some(proc) = model.routing.bgp_processes.get_mut(bgp_idx) else {
        return;
    };
    if toks.len() >= 3 && toks[0] == "bgp" && toks[1] == "router-id" {
        proc.router_id = toks[2].parse::<Ipv4Addr>().ok();
    } else if toks.len() >= 2
        && toks[0] == "network"
        && let Ok(pfx) = toks[1].parse::<Ipv4Prefix>()
    {
        let ip_pfx = IpPrefix::V4(pfx.canonical());
        if !proc.networks.contains(&ip_pfx) {
            proc.networks.push(ip_pfx);
        }
        if toks.len() >= 4 && toks[2] == "route-map" {
            proc.network_policies.insert(ip_pfx, toks[3].to_string());
        }
    } else if toks.len() >= 2
        && toks[0] == "aggregate-address"
        && let Ok(pfx) = toks[1].parse::<Ipv4Prefix>()
    {
        proc.aggregates.push(BgpAggregate {
            prefix: IpPrefix::V4(pfx),
            summary_only: toks.contains(&"summary-only"),
            aggregator: None,
            attribute_policy: None,
        });
    } else if toks.len() >= 2 && toks[0] == "maximum-paths" {
        if toks.len() >= 3 && toks[1] == "ibgp" {
            proc.maximum_paths_ibgp = toks[2].parse::<u32>().ok();
        } else {
            proc.maximum_paths = toks[1].parse::<u32>().ok();
        }
    } else if toks.len() >= 2 && toks[0] == "redistribute" {
        let rm = if toks.len() >= 4 && toks[2] == "route-map" {
            Some(toks[3].to_string())
        } else {
            None
        };
        match toks[1] {
            "connected" => {
                proc.redistribute_connected = true;
                proc.redistribute_connected_policy = rm;
            }
            "static" => {
                proc.redistribute_static = true;
                proc.redistribute_static_policy = rm;
            }
            "ospf" => {
                proc.redistribute_ospf = true;
                proc.redistribute_ospf_policy = rm;
            }
            _ => {}
        }
    }
}

fn parse_frr_bgp_neighbor(bgp_idx: usize, rest: &[&str], model: &mut NeutralConfig) {
    let target = rest[0];
    let attrs = &rest[1..];

    // BGP unnumbered / interface neighbor: `neighbor <iface> interface [peer-group <pg>] [remote-as ...]`
    if attrs.first().copied() == Some("interface") {
        ensure_interface(model, target);
        let tail = &attrs[1..];
        let pg_opt = tail
            .iter()
            .position(|&t| t == "peer-group")
            .and_then(|p| tail.get(p + 1))
            .copied();
        let ras_tok = tail
            .iter()
            .position(|&t| t == "remote-as")
            .and_then(|p| tail.get(p + 1))
            .copied();
        if let Some(proc) = model.routing.bgp_processes.get_mut(bgp_idx) {
            if let Some(pg_name) = pg_opt {
                proc.peer_groups
                    .entry(pg_name.to_string())
                    .or_insert_with(|| BgpPeerGroup::new(pg_name));
            }
            let entry = proc
                .interface_neighbors
                .entry(target.to_string())
                .or_insert_with(|| hier_config_ir::BgpInterfaceNeighbor {
                    interface: target.to_string(),
                    peer_group: None,
                    remote_as: None,
                    remote_as_external: false,
                    extended_nexthop: true,
                });
            if let Some(pg_name) = pg_opt {
                entry.peer_group = Some(pg_name.to_string());
            }
            if let Some(rt) = ras_tok {
                if rt.eq_ignore_ascii_case("external") {
                    entry.remote_as_external = true;
                } else if let Some(asn) = parse_frr_remote_as(rt, proc.local_as) {
                    entry.remote_as = Some(asn);
                }
            }
        }
        if let Some(pg_name) = pg_opt {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Interface, target),
                context: format!("bgp neighbor {target} peer-group {pg_name}"),
                line_text: None,
            });
        }
        return;
    }

    let Some(proc) = model.routing.bgp_processes.get_mut(bgp_idx) else {
        return;
    };
    let local_as = proc.local_as;

    // Peer-group declaration: `neighbor <name> peer-group`
    if attrs == ["peer-group"] {
        proc.peer_groups
            .entry(target.to_string())
            .or_insert_with(|| BgpPeerGroup::new(target));
        return;
    }

    // Concrete IP neighbor
    if let Ok(ip) = target.parse::<IpAddr>() {
        if attrs.len() >= 2 && attrs[0] == "peer-group" {
            let pg_name = attrs[1].to_string();
            proc.peer_groups
                .entry(pg_name.clone())
                .or_insert_with(|| BgpPeerGroup::new(&pg_name));
            proc.neighbors
                .entry(ip)
                .or_insert_with(|| BgpNeighbor::new(ip))
                .peer_group = Some(pg_name);
            return;
        }
        let nbr = proc
            .neighbors
            .entry(ip)
            .or_insert_with(|| BgpNeighbor::new(ip));
        apply_frr_neighbor_attrs(nbr, attrs, local_as);
        return;
    }

    // Named peer-group attribute line
    let pg = proc
        .peer_groups
        .entry(target.to_string())
        .or_insert_with(|| BgpPeerGroup::new(target));
    apply_frr_peer_group_attrs(pg, attrs, local_as);
}

fn parse_frr_remote_as(tok: &str, local_as: u32) -> Option<u32> {
    if tok.eq_ignore_ascii_case("internal") && local_as != 0 {
        Some(local_as)
    } else {
        tok.parse::<u32>().ok()
    }
}

fn apply_frr_neighbor_attrs(nbr: &mut BgpNeighbor, attrs: &[&str], local_as: u32) {
    match attrs {
        ["remote-as", ras, ..] => {
            if let Some(asn) = parse_frr_remote_as(ras, local_as) {
                nbr.remote_as = Some(asn);
            }
        }
        ["description", rest @ ..] if !rest.is_empty() => {
            nbr.description = Some(rest.join(" "));
        }
        ["update-source", src, ..] => {
            if let Ok(ip) = src.parse::<IpAddr>() {
                nbr.local_address = Some(ip);
            } else {
                nbr.update_source = Some((*src).to_string());
            }
        }
        ["ebgp-multihop", ttl, ..] => {
            nbr.ebgp_multihop = ttl.parse::<u8>().ok();
        }
        ["ebgp-multihop"] => {
            nbr.ebgp_multihop = Some(255);
        }
        ["next-hop-self", ..] => nbr.next_hop_self = true,
        ["route-reflector-client", ..] => nbr.route_reflector_client = true,
        ["send-community", ..] => nbr.send_community = true,
        ["activate", ..] => nbr.activated = Some(true),
        ["shutdown", ..] => nbr.enabled = false,
        ["default-originate", "route-map", rm, ..] => {
            nbr.default_originate = true;
            nbr.default_originate_route_map = Some((*rm).to_string());
        }
        ["default-originate", ..] => nbr.default_originate = true,
        ["route-map", rm, "in", ..] => nbr.import_policy = Some((*rm).to_string()),
        ["route-map", rm, "out", ..] => nbr.export_policy = Some((*rm).to_string()),
        ["capability", "extended-nexthop", ..] | ["extended-nexthop", ..] => {
            nbr.extended_nexthop = true;
        }
        ["remove-private-AS" | "remove-private-as", tail @ ..] => {
            nbr.remove_private_as = true;
            for &opt in tail {
                if opt.eq_ignore_ascii_case("all") {
                    nbr.remove_private_as_all = true;
                } else if opt.eq_ignore_ascii_case("replace-as") {
                    nbr.remove_private_as_replace_as = true;
                }
            }
        }
        ["local-as", asn_s, tail @ ..] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                nbr.local_as = Some(asn);
                for &opt in tail {
                    if opt.eq_ignore_ascii_case("no-prepend") {
                        nbr.local_as_no_prepend = true;
                    } else if opt.eq_ignore_ascii_case("replace-as") {
                        nbr.local_as_replace_as = true;
                    }
                }
            }
        }
        ["allowas-in"] => nbr.allowas_in = Some(3),
        ["allowas-in", count_s, ..] => nbr.allowas_in = count_s.parse::<u8>().ok(),
        _ => {}
    }
}

fn apply_frr_peer_group_attrs(pg: &mut BgpPeerGroup, attrs: &[&str], local_as: u32) {
    match attrs {
        ["remote-as", ras, ..] => {
            if let Some(asn) = parse_frr_remote_as(ras, local_as) {
                pg.remote_as = Some(asn);
            }
        }
        ["description", rest @ ..] if !rest.is_empty() => {
            pg.description = Some(rest.join(" "));
        }
        ["update-source", src, ..] => {
            if let Ok(ip) = src.parse::<IpAddr>() {
                pg.local_address = Some(ip);
            } else {
                pg.update_source = Some((*src).to_string());
            }
        }
        ["ebgp-multihop", ttl, ..] => {
            pg.ebgp_multihop = ttl.parse::<u8>().ok();
        }
        ["ebgp-multihop"] => {
            pg.ebgp_multihop = Some(255);
        }
        ["next-hop-self", ..] => pg.next_hop_self = true,
        ["route-reflector-client", ..] => pg.route_reflector_client = true,
        ["send-community", ..] => pg.send_community = true,
        ["shutdown", ..] => pg.enabled = false,
        ["default-originate", "route-map", rm, ..] => {
            pg.default_originate = true;
            pg.default_originate_route_map = Some((*rm).to_string());
        }
        ["default-originate", ..] => pg.default_originate = true,
        ["route-map", rm, "in", ..] => pg.import_policy = Some((*rm).to_string()),
        ["route-map", rm, "out", ..] => pg.export_policy = Some((*rm).to_string()),
        ["capability", "extended-nexthop", ..] | ["extended-nexthop", ..] => {
            pg.extended_nexthop = true;
        }
        ["remove-private-AS" | "remove-private-as", tail @ ..] => {
            pg.remove_private_as = true;
            for &opt in tail {
                if opt.eq_ignore_ascii_case("all") {
                    pg.remove_private_as_all = true;
                } else if opt.eq_ignore_ascii_case("replace-as") {
                    pg.remove_private_as_replace_as = true;
                }
            }
        }
        ["local-as", asn_s, tail @ ..] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                pg.local_as = Some(asn);
                for &opt in tail {
                    if opt.eq_ignore_ascii_case("no-prepend") {
                        pg.local_as_no_prepend = true;
                    } else if opt.eq_ignore_ascii_case("replace-as") {
                        pg.local_as_replace_as = true;
                    }
                }
            }
        }
        ["allowas-in"] => pg.allowas_in = Some(3),
        ["allowas-in", count_s, ..] => pg.allowas_in = count_s.parse::<u8>().ok(),
        _ => {}
    }
}

fn parse_frr_route_map_header(rest: &str, model: &mut NeutralConfig) -> Option<(String, usize)> {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 3 {
        return None;
    }
    let name = toks[0].to_string();
    let action = match toks[1] {
        "permit" => RoutePolicyAction::Permit,
        "deny" => RoutePolicyAction::Deny,
        _ => return None,
    };
    let seq = toks[2].parse::<u32>().ok()?;
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, &name));
    let policy = model
        .policy_mut()
        .route_policies
        .entry(name.clone())
        .or_insert_with(|| RoutePolicy {
            name: name.clone(),
            statements: Vec::new(),
        });
    let mut stmt = RoutePolicyStatement::new(action);
    stmt.sequence = Some(seq);
    policy.statements.push(stmt);
    Some((name, policy.statements.len() - 1))
}

fn parse_frr_route_map_line(
    rm_name: &str,
    stmt_idx: usize,
    trimmed: &str,
    model: &mut NeutralConfig,
) {
    let Some(policy) = model.policy_mut().route_policies.get_mut(rm_name) else {
        return;
    };
    let Some(stmt) = policy.statements.get_mut(stmt_idx) else {
        return;
    };
    let toks: Vec<&str> = trimmed.split_whitespace().collect();
    match toks.as_slice() {
        ["set", "community", rest @ ..] if !rest.is_empty() => {
            let additive = rest.contains(&"additive");
            for &c in rest {
                if c == "additive" {
                    continue;
                }
                let norm = normalize_bgp_community(c);
                if additive {
                    stmt.add_communities.push(norm);
                } else {
                    stmt.set_communities.push(norm);
                }
            }
        }
        ["match", "community", cl, ..] => {
            stmt.match_communities.push(normalize_bgp_community(cl));
        }
        ["match", "ip" | "ipv6", "address", "prefix-list", pl, ..] => {
            stmt.match_prefix_lists.push((*pl).to_string());
        }
        ["call", sub_rm, ..] => {
            stmt.call_policy = Some((*sub_rm).to_string());
        }
        ["on-match", "next", ..] => {
            stmt.fallthrough = true;
            stmt.on_match = hier_config_ir::TermFlow::NextTerm {
                target_seq: None,
                match_original: false,
            };
        }
        ["set", "local-preference", lp] => {
            stmt.set_local_preference = lp.parse::<u32>().ok();
        }
        ["set", "metric", med] => {
            stmt.set_metric = med.parse::<u32>().ok();
        }
        ["set", "as-path", "prepend", rest @ ..] => {
            for tok in rest {
                if let Ok(asn) = tok.parse::<u32>() {
                    stmt.set_as_path_prepend.push(asn);
                }
            }
        }
        _ => {}
    }
}

fn parse_frr_prefix_list(rest: &str, model: &mut NeutralConfig) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 3 || toks.get(1) == Some(&"description") {
        return;
    }
    let name = toks[0].to_string();
    let mut idx = 1;
    let mut seq: Option<u32> = None;
    if toks.get(idx) == Some(&"seq")
        && let Some(s) = toks.get(idx + 1).and_then(|v| v.parse::<u32>().ok())
    {
        seq = Some(s);
        idx += 2;
    }
    let Some(&act_tok) = toks.get(idx) else {
        return;
    };
    let action = match act_tok {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return,
    };
    let Some(&pfx_tok) = toks.get(idx + 1) else {
        return;
    };
    let pfx = if pfx_tok.eq_ignore_ascii_case("any") {
        let Ok(zero) = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0) else {
            return;
        };
        zero
    } else if let Ok(p) = pfx_tok.parse::<Ipv4Prefix>() {
        p
    } else {
        return;
    };
    let tail = &toks[idx + 2..];
    let ge = tail
        .windows(2)
        .find(|w| w[0] == "ge")
        .and_then(|w| w[1].parse::<u8>().ok());
    let mut le = tail
        .windows(2)
        .find(|w| w[0] == "le")
        .and_then(|w| w[1].parse::<u8>().ok());
    if pfx_tok.eq_ignore_ascii_case("any") && ge.is_none() && le.is_none() {
        le = Some(32);
    }
    if ge.is_some() && le.is_none() {
        le = Some(32);
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::PrefixList, &name));
    let pl = model
        .policy_mut()
        .prefix_lists
        .entry(name.clone())
        .or_insert_with(|| hier_config_ir::PrefixList {
            name,
            entries: Vec::new(),
        });
    pl.entries.push(hier_config_ir::PrefixListEntry {
        sequence: seq,
        action,
        prefix: IpPrefix::V4(pfx),
        min_prefix_len: ge,
        max_prefix_len: le,
    });
}

fn parse_frr_community_list(rest: &str, model: &mut NeutralConfig) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    // `bgp|ip community-list [standard|expanded] <name> [seq <N>] permit|deny <comm...>`
    if toks.len() < 3 {
        return;
    }
    let (expanded, mut idx) = match toks[0].to_ascii_lowercase().as_str() {
        "standard" => (false, 1),
        "expanded" => (true, 1),
        _ => (false, 0),
    };
    let Some(&raw_name) = toks.get(idx) else {
        return;
    };
    let name = raw_name.to_string();
    idx += 1;
    if toks.get(idx) == Some(&"seq") {
        idx += 2;
    }
    let Some(&act_tok) = toks.get(idx) else {
        return;
    };
    let action = match act_tok {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return,
    };
    let communities: Vec<String> = toks
        .get(idx + 1..)
        .unwrap_or(&[])
        .iter()
        .map(|t| normalize_bgp_community(t))
        .collect();
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::CommunityList, &name));
    let cl = model
        .policy_mut()
        .community_lists
        .entry(name.clone())
        .or_insert_with(|| CommunityList {
            name,
            expanded,
            entries: Vec::new(),
        });
    cl.entries.push(CommunityListEntry {
        action,
        communities,
    });
}

#[allow(clippy::cognitive_complexity)]
fn parse_sonic_config_db(root: &serde_json::Value) -> NeutralConfig {
    let mut model = NeutralConfig::new();

    if let Some(meta) = root.pointer("/DEVICE_METADATA/localhost") {
        if let Some(h) = meta.get("hostname").and_then(serde_json::Value::as_str) {
            model.system.hostname = Some(h.to_string());
        }
        if let Some(asn_str) = meta.get("bgp_asn").and_then(serde_json::Value::as_str)
            && let Ok(asn) = asn_str.parse::<u32>()
        {
            let _ = ensure_bgp_vrf(&mut model, DEFAULT_VRF, asn);
        }
    }

    if let Some(ports) = root.get("PORT").and_then(serde_json::Value::as_object) {
        parse_sonic_ports(ports, &mut model);
    }

    for section in ["INTERFACE", "LOOPBACK_INTERFACE", "VLAN_INTERFACE"] {
        if let Some(obj) = root.get(section).and_then(serde_json::Value::as_object) {
            for key in obj.keys() {
                if let Some((ifname, cidr)) = key.split_once('|')
                    && let Ok(pfx) = cidr.parse::<Ipv4Prefix>()
                {
                    let iface = model
                        .interfaces
                        .entry(ifname.to_string())
                        .or_insert_with(|| NeutralInterface::new(ifname));
                    if !iface.ipv4_addresses().contains(&pfx) {
                        iface.l3_mut().ipv4_addresses.push(pfx);
                    }
                }
            }
        }
    }

    if let Some(vlans) = root.get("VLAN").and_then(serde_json::Value::as_object) {
        for key in vlans.keys() {
            if let Some(vid_s) = key.strip_prefix("Vlan")
                && let Ok(vid) = vid_s.parse::<u16>()
            {
                model
                    .switching_mut()
                    .vlans
                    .entry(vid)
                    .or_insert_with(|| NeutralVlan::new(vid));
            }
        }
    }

    if let Some(neighbors) = root
        .get("BGP_NEIGHBOR")
        .and_then(serde_json::Value::as_object)
    {
        for (ip_str, vals) in neighbors {
            if let Ok(ip) = ip_str.parse::<Ipv4Addr>()
                && let Some(asn_s) = vals.get("asn").and_then(serde_json::Value::as_str)
                && let Ok(ras) = asn_s.parse::<u32>()
            {
                let proc = ensure_bgp_vrf(&mut model, DEFAULT_VRF, 0);
                let mut nbr = BgpNeighbor::new(IpAddr::V4(ip));
                nbr.remote_as = Some(ras);
                proc.neighbors.insert(IpAddr::V4(ip), nbr);
            }
        }
    }

    if let Some(routes) = root
        .get("STATIC_ROUTE")
        .and_then(serde_json::Value::as_object)
    {
        for (pfx_str, vals) in routes {
            if let Ok(pfx) = pfx_str.parse::<Ipv4Prefix>()
                && let Some(nh_str) = vals.get("nexthop").and_then(serde_json::Value::as_str)
                && let Ok(nh) = nh_str.parse::<Ipv4Addr>()
            {
                model.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: IpPrefix::V4(pfx),
                    next_hop: StaticRouteNextHop::Ip {
                        address: IpAddr::V4(nh),
                    },
                    admin_distance: None,
                    tag: None,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                    no_resolve: false,
                });
            }
        }
    }

    if let Some(frr_text) = root.get("frr_conf").and_then(serde_json::Value::as_str) {
        parse_frr_conf_into(frr_text, &mut model);
    }

    model
}

fn parse_sonic_ports(
    ports: &serde_json::Map<String, serde_json::Value>,
    model: &mut NeutralConfig,
) {
    for (ifname, vals) in ports {
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Interface, ifname));
        let iface = model
            .interfaces
            .entry(ifname.clone())
            .or_insert_with(|| NeutralInterface::new(ifname));
        if let Some(speed_mbps) = vals
            .get("speed")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()))
            && speed_mbps > 0
        {
            let kbps_u64 = speed_mbps.saturating_mul(1000);
            iface.bandwidth_kbps = Some(kbps_u64);
            let kbps = u32::try_from(kbps_u64).unwrap_or(u32::MAX);
            iface
                .protocols_mut()
                .eigrp
                .get_or_insert_default()
                .bandwidth_kbps = Some(kbps);
        }
        if let Some(mtu) = vals
            .get("mtu")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()))
            .and_then(|m| u32::try_from(m).ok())
        {
            iface.mtu = Some(mtu);
        }
        if let Some(admin) = vals.get("admin_status").and_then(serde_json::Value::as_str) {
            if admin.eq_ignore_ascii_case("down") {
                iface.enabled = false;
            } else if admin.eq_ignore_ascii_case("up") {
                iface.enabled = true;
            }
        }
        if let Some(desc) = vals.get("description").and_then(serde_json::Value::as_str)
            && !desc.is_empty()
        {
            iface.set_description(desc.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cumulus_nclu_bgp_and_interfaces() {
        let cfg = concat!(
            "net add hostname leaf-cumulus-01\n",
            "net add interface swp1 ip address 192.0.2.1/30\n",
            "net add bond bond0 bond slaves swp2,swp3\n",
            "net add bgp autonomous-system 65500\n",
            "net add bgp router-id 192.0.2.1\n",
            "net add bgp neighbor 192.0.2.2 remote-as 65501\n",
            "net add routing route 203.0.113.0/24 192.0.2.2\n",
        );
        let model = parse_frr_cumulus_sonic_config(cfg);
        assert_eq!(model.system.hostname.as_deref(), Some("leaf-cumulus-01"));
        assert!(model.interfaces.contains_key("swp1"));
        assert_eq!(model.interfaces["swp2"].bundle_id(), Some("bond0"));
        assert_eq!(model.routing.bgp_processes.len(), 1);
        assert_eq!(model.routing.bgp_processes[0].local_as, 65500);
        assert_eq!(model.routing.bgp_processes[0].neighbors.len(), 1);
        assert_eq!(model.routing.static_routes.len(), 1);
    }

    #[test]
    fn parses_frr_conf_and_sonic_config_db() {
        let frr = concat!(
            "hostname frr-spine-01\n",
            "interface eth0\n",
            " ip address 192.0.2.1/30\n",
            "!\n",
            "router bgp 65001\n",
            " bgp router-id 192.0.2.1\n",
            " neighbor 192.0.2.2 remote-as 65002\n",
            " network 198.51.100.0/24\n",
            "!\n",
        );
        let frr_model = parse_frr_cumulus_sonic_config(frr);
        assert_eq!(frr_model.system.hostname.as_deref(), Some("frr-spine-01"));
        assert_eq!(frr_model.routing.bgp_processes[0].neighbors.len(), 1);
        assert_eq!(frr_model.routing.bgp_processes[0].networks.len(), 1);

        let sonic = r#"{
            "DEVICE_METADATA": { "localhost": { "hostname": "sonic-leaf-01", "bgp_asn": "65100" } },
            "INTERFACE": { "Ethernet0|192.0.2.5/30": {} },
            "VLAN": { "Vlan100": {} },
            "BGP_NEIGHBOR": { "192.0.2.6": { "asn": "65200" } },
            "STATIC_ROUTE": { "203.0.113.0/24": { "nexthop": "192.0.2.6" } }
        }"#;
        let sonic_model = parse_frr_cumulus_sonic_config(sonic);
        assert_eq!(
            sonic_model.system.hostname.as_deref(),
            Some("sonic-leaf-01")
        );
        assert!(sonic_model.interfaces.contains_key("Ethernet0"));
        assert!(sonic_model.vlans().is_some_and(|v| v.contains_key(&100)));
        assert_eq!(sonic_model.routing.bgp_processes[0].neighbors.len(), 1);
        assert_eq!(sonic_model.routing.static_routes.len(), 1);
    }

    #[test]
    fn parses_cumulus_nclu_vxlan_l2_and_l3_evpn() {
        let cfg = concat!(
            "net add hostname Leaf1\n",
            "net add bgp autonomous-system 65000\n",
            "net add bgp router-id 1.1.1.3\n",
            "net add bgp l2vpn evpn neighbor swp1 activate\n",
            "net add bgp l2vpn evpn advertise-all-vni\n",
            "net add bgp vrf vrf1 autonomous-system 65000\n",
            "net add bgp vrf vrf1 l2vpn evpn advertise ipv4 unicast\n",
            "net add vrf vrf1 vni 1004001\n",
            "net add vxlan vni10 vxlan id 10010\n",
            "net add vxlan vni4001 vxlan id 1004001\n",
            "net add vlan 10 ip address 192.168.10.101/24\n",
            "net add vlan 10 vlan-id 10\n",
            "net add vlan 10 vrf vrf1\n",
            "net add vxlan vni10 bridge access 10\n",
            "net add vxlan vni4001 bridge access 4001\n",
            "net add vxlan vni10,4001 vxlan local-tunnelip 1.1.1.3\n",
        );
        let model = parse_frr_cumulus_sonic_config(cfg);
        assert_eq!(model.system.hostname.as_deref(), Some("Leaf1"));
        assert_eq!(model.routing.bgp_processes.len(), 2);
        let l2 = model
            .vxlan_vnis()
            .and_then(|m| m.get(&10010))
            .expect("L2 VNI 10010");
        assert!(!l2.is_l3);
        assert_eq!(l2.vlan, Some(10));
        assert_eq!(l2.vrf.as_deref(), Some("vrf1"));
        assert_eq!(l2.vtep_ip, Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 3))));

        let l3 = model
            .vxlan_vnis()
            .and_then(|m| m.get(&1_004_001))
            .expect("L3 VNI 1004001");
        assert!(l3.is_l3);
        assert_eq!(l3.vrf.as_deref(), Some("vrf1"));
        assert_eq!(l3.vlan, Some(4001));
        assert_eq!(l3.vtep_ip, Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 3))));
    }
}
