//! Palo Alto Networks Prisma SD-WAN (`CloudGenix` / ION) Strata Cloud Manager (SCM)
//! site and element YAML/JSON codec.
//!
//! Parses SCM site exports (`sites v4.x` containing `waninterfaces`, `hubclusters`,
//! `bind_hubclusters`, `spokeclusters`, and multi-device `elements v3.x`) as well as
//! standalone element YAML/JSON documents into vendor-neutral [`NeutralDeviceConfig`]
//! instances with structured [`ResidualConfig`] tracking for unmodeled SCM knobs.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::firewall_codecs::{ensure_vrf, ensure_zone};
use hier_config_core::{Driver, Platform, Tree};
use hier_config_ir::NeutralDeviceConfig;
use hier_config_ir::management::{
    AaaGroupMember, AaaGroupProtocol, AaaServerGroup, DnsServerEntry, FlowExportProtocol,
    FlowExporterConfig, ManagementConfig, NtpServerEntry, SnmpV3User, SshServiceConfig,
    SyslogTarget,
};
use hier_config_ir::multicast::{InterfaceMulticastConfig, PimMode};
use hier_config_ir::nfv_sdwan::{SdWanOverlayConfig, SdWanTopologyMode, TransparentBridgeChain};
use hier_config_ir::policy_fwd::NatPool;
use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::residual::ResidualConfig;
use hier_config_ir::routing::{BgpNeighbor, BgpProcess, OspfProcess};
use hier_config_ir::schema::{
    DEFAULT_VRF, NeutralConfig, NeutralInterface, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop,
};
use hier_config_ir::secret::SecretValue;
use hier_config_ir::stp::DeviceRole;
use serde_json::{Map, Number, Value};

/// Parsed result for a full Palo Alto Prisma SD-WAN (ION) SCM site YAML/JSON export.
#[derive(Debug, Clone)]
pub struct PaloAltoIonSiteResult {
    /// Site name from the top-level `sites v*` mapping.
    pub site_name: String,
    /// Per-element lowered [`NeutralDeviceConfig`] keyed by ION element hostname.
    pub devices: BTreeMap<String, NeutralDeviceConfig>,
    /// Site-scoped unmodeled SCM settings (policy stack IDs, HA cluster metadata, WAN BWC/LQM).
    pub site_residuals: Vec<String>,
}

/// Parses a Palo Alto Prisma SD-WAN (ION) SCM site or single-element YAML/JSON
/// configuration into a single [`NeutralConfig`] (first element for multi-device sites).
#[must_use]
pub fn parse_palo_alto_ion_config(input: &str) -> NeutralConfig {
    parse_palo_alto_ion_site(input)
        .ok()
        .and_then(|mut res| res.devices.pop_first().map(|(_, dev)| dev.neutral))
        .unwrap_or_default()
}

/// Parses a Palo Alto Prisma SD-WAN (ION) SCM site YAML/JSON export (or standalone
/// element document) into per-device [`NeutralDeviceConfig`]s with residual tracking.
///
/// # Errors
/// Returns an error string if the input is not valid YAML or JSON.
pub fn parse_palo_alto_ion_site(input: &str) -> Result<PaloAltoIonSiteResult, String> {
    let root = parse_palo_alto_ion_yaml_value(input)?;
    let Some(root_map) = root.as_object() else {
        return Err("expected top-level YAML/JSON mapping".to_owned());
    };

    if let Some(sites_map) = root_map.v_obj("sites")
        && let Some((site_name, site_val)) = sites_map.iter().next()
        && let Some(site_map) = site_val.as_object()
    {
        return Ok(lower_site(site_name, site_map));
    }

    // Fallback: standalone element object
    let elem_name = root_map
        .s("name")
        .or_else(|| root_map.s("hostname"))
        .unwrap_or("ion-element")
        .to_owned();
    let site_ctx = SiteContext::default();
    let dev = lower_element(&elem_name, root_map, &site_ctx);
    let mut devices = BTreeMap::new();
    devices.insert(elem_name, dev);
    Ok(PaloAltoIonSiteResult {
        site_name: "standalone".to_owned(),
        devices,
        site_residuals: Vec::new(),
    })
}

/// Zero-dependency parser converting canonical block-style SCM YAML (or JSON)
/// into a [`serde_json::Value`].
///
/// # Errors
/// Returns an error string if the document cannot be parsed.
pub fn parse_palo_alto_ion_yaml_value(input: &str) -> Result<Value, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return serde_json::from_str(trimmed).map_err(|e| format!("JSON parse error: {e}"));
    }

    let lines = tokenize_yaml_lines(input);
    if lines.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut cursor = 0usize;
    let base_indent = lines[0].indent;
    Ok(parse_yaml_block(&lines, &mut cursor, base_indent))
}

#[derive(Debug, Clone)]
struct YamlLine<'a> {
    indent: usize,
    text: &'a str,
}

fn tokenize_yaml_lines(input: &str) -> Vec<YamlLine<'_>> {
    let mut out = Vec::new();
    for raw in input.lines() {
        let stripped_cr = raw.strip_suffix('\r').unwrap_or(raw);
        let indent = stripped_cr.bytes().take_while(|&b| b == b' ').count();
        let rest = &stripped_cr[indent..];
        if rest.is_empty() || rest.starts_with('#') || rest == "---" || rest == "..." {
            continue;
        }
        out.push(YamlLine { indent, text: rest });
    }
    out
}

fn parse_yaml_block(lines: &[YamlLine<'_>], cursor: &mut usize, min_indent: usize) -> Value {
    if *cursor >= lines.len() || lines[*cursor].indent < min_indent {
        return Value::Null;
    }
    if is_seq_line(lines[*cursor].text) {
        parse_yaml_seq(lines, cursor, lines[*cursor].indent)
    } else {
        parse_yaml_map(lines, cursor, lines[*cursor].indent)
    }
}

fn is_seq_line(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn parse_yaml_seq(lines: &[YamlLine<'_>], cursor: &mut usize, seq_indent: usize) -> Value {
    let mut arr = Vec::new();
    while *cursor < lines.len() {
        let line = &lines[*cursor];
        if line.indent < seq_indent || (line.indent == seq_indent && !is_seq_line(line.text)) {
            break;
        }
        if line.indent > seq_indent {
            break;
        }
        let after_dash = line.text.strip_prefix('-').unwrap_or("").trim_start();
        let item_indent = seq_indent + 2;
        *cursor += 1;

        if after_dash.is_empty() {
            if *cursor < lines.len() && lines[*cursor].indent > seq_indent {
                let child_indent = lines[*cursor].indent;
                arr.push(parse_yaml_block(lines, cursor, child_indent));
            } else {
                arr.push(Value::Null);
            }
        } else if let Some((k, v_part)) = split_yaml_key_val(after_dash) {
            let mut map = Map::new();
            let first_val = parse_yaml_map_value(lines, cursor, item_indent, v_part);
            map.insert(unquote_yaml_str(k), first_val);
            while *cursor < lines.len() && lines[*cursor].indent >= item_indent {
                let next_line = &lines[*cursor];
                if next_line.indent > item_indent || is_seq_line(next_line.text) {
                    break;
                }
                *cursor += 1;
                if let Some((nk, nv)) = split_yaml_key_val(next_line.text) {
                    let val = parse_yaml_map_value(lines, cursor, item_indent, nv);
                    map.insert(unquote_yaml_str(nk), val);
                }
            }
            arr.push(Value::Object(map));
        } else {
            arr.push(parse_yaml_scalar(after_dash));
        }
    }
    Value::Array(arr)
}

fn parse_yaml_map(lines: &[YamlLine<'_>], cursor: &mut usize, map_indent: usize) -> Value {
    let mut map = Map::new();
    while *cursor < lines.len() {
        let line = &lines[*cursor];
        if line.indent < map_indent {
            break;
        }
        if line.indent > map_indent || is_seq_line(line.text) {
            break;
        }
        *cursor += 1;
        if let Some((k, v_part)) = split_yaml_key_val(line.text) {
            let val = parse_yaml_map_value(lines, cursor, map_indent, v_part);
            map.insert(unquote_yaml_str(k), val);
        }
    }
    Value::Object(map)
}

fn parse_yaml_map_value(
    lines: &[YamlLine<'_>],
    cursor: &mut usize,
    parent_indent: usize,
    v_part: &str,
) -> Value {
    let v_trimmed = v_part.trim();
    if !v_trimmed.is_empty() {
        return parse_yaml_scalar(v_trimmed);
    }
    if *cursor < lines.len() {
        let next = &lines[*cursor];
        // YAML allows sequence items at the same indent as their mapping key
        if next.indent > parent_indent || (next.indent == parent_indent && is_seq_line(next.text)) {
            return parse_yaml_block(lines, cursor, next.indent);
        }
    }
    Value::Null
}

fn split_yaml_key_val(text: &str) -> Option<(&str, &str)> {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => {
                let escaped = i > 0 && bytes[i - 1] == b'\\';
                if !escaped {
                    in_double = !in_double;
                }
            }
            b':' if !in_single && !in_double => {
                let at_end = i + 1 == bytes.len();
                let next_ws = !at_end && matches!(bytes[i + 1], b' ' | b'\t');
                if at_end || next_ws {
                    let key = text[..i].trim();
                    let val = if at_end { "" } else { text[i + 1..].trim() };
                    return Some((key, val));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn unquote_yaml_str(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        return t[1..t.len() - 1].replace("''", "'");
    }
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        return serde_json::from_str::<String>(t).unwrap_or_else(|_| t[1..t.len() - 1].to_owned());
    }
    t.to_owned()
}

fn parse_yaml_scalar(s: &str) -> Value {
    let t = strip_unquoted_comment(s).trim();
    if t.is_empty() || t == "null" || t == "Null" || t == "NULL" || t == "~" {
        return Value::Null;
    }
    if t == "{}" {
        return Value::Object(Map::new());
    }
    if t == "[]" {
        return Value::Array(Vec::new());
    }
    if (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
        || (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
    {
        return Value::String(unquote_yaml_str(t));
    }
    if t == "true" || t == "True" || t == "TRUE" {
        return Value::Bool(true);
    }
    if t == "false" || t == "False" || t == "FALSE" {
        return Value::Bool(false);
    }
    if let Ok(n) = t.parse::<i64>() {
        return Value::Number(Number::from(n));
    }
    if let Ok(u) = t.parse::<u64>() {
        return Value::Number(Number::from(u));
    }
    if let Ok(f) = t.parse::<f64>()
        && let Some(num) = Number::from_f64(f)
    {
        return Value::Number(num);
    }
    Value::String(t.to_owned())
}

fn strip_unquoted_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => {
                if i == 0 || bytes[i - 1] != b'\\' {
                    in_double = !in_double;
                }
            }
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1] == b' ') => {
                return &s[..i];
            }
            _ => {}
        }
    }
    s
}

#[derive(Debug, Default)]
struct SiteContext {
    site_id: u32,
    topology_mode: SdWanTopologyMode,
    wan_labels: BTreeMap<String, String>,
}

fn find_versioned_key<'a>(
    map: &'a Map<String, Value>,
    prefix: &str,
) -> Option<(&'a str, &'a Value)> {
    map.iter()
        .find(|(k, _)| {
            k.as_str() == prefix
                || k.strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with(" v") || rest.starts_with('_'))
        })
        .map(|(k, v)| (k.as_str(), v))
}

trait IonMapExt {
    fn s(&self, k: &str) -> Option<&str>;
    fn ns(&self, k: &str) -> Option<&str>;
    fn b(&self, k: &str) -> Option<bool>;
    fn obj(&self, k: &str) -> Option<&Map<String, Value>>;
    fn arr(&self, k: &str) -> Option<&[Value]>;
    fn u32_val(&self, k: &str) -> Option<u32>;
    fn u16_val(&self, k: &str) -> Option<u16>;
    fn parsed<T: std::str::FromStr>(&self, k: &str) -> Option<T>;
    fn v_obj(&self, prefix: &str) -> Option<&Map<String, Value>>;
    fn v_arr(&self, prefix: &str) -> Option<&[Value]>;
}

impl IonMapExt for Map<String, Value> {
    fn s(&self, k: &str) -> Option<&str> {
        self.get(k).and_then(Value::as_str)
    }
    fn ns(&self, k: &str) -> Option<&str> {
        self.s(k).filter(|s| !s.is_empty())
    }
    fn b(&self, k: &str) -> Option<bool> {
        self.get(k).and_then(Value::as_bool)
    }
    fn obj(&self, k: &str) -> Option<&Map<String, Value>> {
        self.get(k).and_then(Value::as_object)
    }
    fn arr(&self, k: &str) -> Option<&[Value]> {
        self.get(k).and_then(Value::as_array).map(Vec::as_slice)
    }
    fn u32_val(&self, k: &str) -> Option<u32> {
        self.get(k).and_then(value_as_u32)
    }
    fn u16_val(&self, k: &str) -> Option<u16> {
        self.get(k)
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
    }
    fn parsed<T: std::str::FromStr>(&self, k: &str) -> Option<T> {
        self.s(k).and_then(|s| s.parse().ok())
    }
    fn v_obj(&self, prefix: &str) -> Option<&Map<String, Value>> {
        find_versioned_key(self, prefix).and_then(|(_, v)| v.as_object())
    }
    fn v_arr(&self, prefix: &str) -> Option<&[Value]> {
        find_versioned_key(self, prefix)
            .and_then(|(_, v)| v.as_array())
            .map(Vec::as_slice)
    }
}

fn resolve_vrf(m: &Map<String, Value>, model: &mut NeutralConfig) -> String {
    let vrf = m
        .ns("vrf_context_id")
        .filter(|s| !s.eq_ignore_ascii_case("default"))
        .unwrap_or(DEFAULT_VRF)
        .to_owned();
    if vrf != DEFAULT_VRF {
        ensure_vrf(model, &vrf);
    }
    vrf
}

fn derive_site_id(site_name: &str) -> u32 {
    let digits: String = site_name.chars().take_while(char::is_ascii_digit).collect();
    if let Ok(id) = digits.parse::<u32>()
        && id > 0
    {
        return id;
    }
    let mut hash: u32 = 2_166_136_261;
    for b in site_name.bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16_777_619);
    }
    hash.max(1)
}

fn lower_site(site_name: &str, site_map: &Map<String, Value>) -> PaloAltoIonSiteResult {
    let mut ctx = SiteContext {
        site_id: derive_site_id(site_name),
        topology_mode: SdWanTopologyMode::FullMesh,
        wan_labels: BTreeMap::new(),
    };
    let mut site_residuals = Vec::new();

    if let Some(wan_map) = site_map.v_obj("waninterfaces") {
        for (wan_name, wan_obj) in wan_map {
            let label = wan_obj
                .as_object()
                .and_then(|m| m.ns("label_id"))
                .unwrap_or(wan_name.as_str());
            ctx.wan_labels.insert(wan_name.clone(), label.to_owned());
            collect_wan_residuals(wan_name, wan_obj, &mut site_residuals);
        }
    }

    if let Some(arr) = site_map.v_arr("bind_hubclusters") {
        let mut hubs = BTreeSet::new();
        for m in arr.iter().filter_map(Value::as_object) {
            for (hub_site, cluster_val) in m {
                if let Some(cluster) = cluster_val.as_str() {
                    hubs.insert(format!("{hub_site}:{cluster}"));
                } else {
                    hubs.insert(hub_site.clone());
                }
            }
        }
        if !hubs.is_empty() {
            ctx.topology_mode = SdWanTopologyMode::HubAndSpoke { hubs };
        }
    }

    collect_site_residuals(site_map, &mut site_residuals);

    let mut devices = BTreeMap::new();
    if let Some(elems_map) = site_map.v_obj("elements") {
        for (elem_name, elem_val) in elems_map {
            if let Some(elem_map) = elem_val.as_object() {
                devices.insert(elem_name.clone(), lower_element(elem_name, elem_map, &ctx));
            }
        }
    }

    PaloAltoIonSiteResult {
        site_name: site_name.to_owned(),
        devices,
        site_residuals,
    }
}

fn collect_wan_residuals(wan_name: &str, wan_obj: &Value, out: &mut Vec<String>) {
    let Some(m) = wan_obj.as_object() else {
        return;
    };
    for key in [
        "bfd_mode",
        "bwc_enabled",
        "lqm_enabled",
        "link_bw_up",
        "link_bw_down",
        "cost",
        "network_id",
        "network_type",
        "vpnlink_configuration",
    ] {
        if let Some(val) = m.get(key)
            && !is_empty_yaml_val(val)
        {
            out.push(format!(
                "site.waninterfaces.{wan_name}.{key}: {}",
                format_compact(val)
            ));
        }
    }
}

fn collect_site_residuals(site_map: &Map<String, Value>, out: &mut Vec<String>) {
    for (k, v) in site_map {
        if k.starts_with("elements")
            || k.starts_with("waninterfaces")
            || k.starts_with("bind_hubclusters")
            || matches!(
                k.as_str(),
                "admin_state"
                    | "description"
                    | "element_cluster_role"
                    | "address"
                    | "location"
                    | "tags"
                    | "extended_tags"
            )
            || is_empty_yaml_val(v)
        {
            continue;
        }
        out.push(format!("site.{k}: {}", format_compact(v)));
    }
}

fn lower_element(
    elem_name: &str,
    elem_map: &Map<String, Value>,
    site_ctx: &SiteContext,
) -> NeutralDeviceConfig {
    let mut model = NeutralConfig::default();
    let mut residual_tree = Tree::new(Driver::for_platform(Platform::Generic));
    let mut mgmt = ManagementConfig::default();
    let mut tunnel_colors = BTreeMap::new();
    let mut first_ipv4: Option<IpAddr> = None;

    model.system.hostname = Some(elem_name.to_owned());
    model.system.device_role = Some(DeviceRole::SdWanEdge);
    model.system.ip_forwarding = Some(elem_map.b("l3_lan_forwarding").unwrap_or(true));

    if let Some(ifaces_map) = elem_map.v_obj("interfaces") {
        lower_ion_interfaces(
            ifaces_map,
            site_ctx,
            &mut model,
            &mut mgmt,
            &mut tunnel_colors,
            &mut first_ipv4,
            &mut residual_tree,
        );
    }

    if let Some(routing_map) = elem_map.obj("routing") {
        lower_ion_routing(routing_map, &mut model, &mut residual_tree);
    }

    lower_ion_ospf(elem_map, &mut model, &mut residual_tree);
    lower_ion_multicast(elem_map, &mut model);
    lower_ion_management(elem_map, &mut mgmt, &mut residual_tree);
    lower_ion_element_residuals(elem_map, &mut residual_tree);

    if !mgmt.is_empty() {
        model.management = Some(Arc::new(mgmt));
    }

    let system_ip = first_ipv4.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if !tunnel_colors.is_empty() || !matches!(site_ctx.topology_mode, SdWanTopologyMode::FullMesh) {
        model.overlays.get_or_insert_default().sdwan_overlay = Some(SdWanOverlayConfig {
            site_id: site_ctx.site_id,
            system_ip,
            topology_mode: site_ctx.topology_mode.clone(),
            tunnel_colors,
            sla_classes: BTreeMap::new(),
            path_policies: Vec::new(),
        });
    }

    let residual = ResidualConfig {
        source_platform: None,
        tree: Box::new(residual_tree),
        dormant_roots: BTreeSet::new(),
    };
    NeutralDeviceConfig::new(model, residual)
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn lower_ion_interfaces(
    ifaces_map: &Map<String, Value>,
    site_ctx: &SiteContext,
    model: &mut NeutralConfig,
    mgmt: &mut ManagementConfig,
    tunnel_colors: &mut BTreeMap<String, String>,
    first_ipv4: &mut Option<IpAddr>,
    residual_tree: &mut Tree,
) {
    let mut bundle_members: Vec<(String, String)> = Vec::new();
    let mut dns_seen: BTreeSet<String> = BTreeSet::new();

    for (iface_name, iface_val) in ifaces_map {
        let Some(im) = iface_val.as_object() else {
            continue;
        };
        let iface_type = im.s("type").unwrap_or("port");
        if iface_type == "bypasspair" {
            lower_bypass_pair(iface_name, im, model);
            continue;
        }

        let vrf_name = resolve_vrf(im, model);
        let mut iface = NeutralInterface::new(iface_name.clone());
        if vrf_name != DEFAULT_VRF {
            iface.l3_mut().vrf = Some(vrf_name.clone());
        }
        iface.enabled = Some(im.b("admin_up").unwrap_or(true));
        if let Some(desc) = im.ns("description") {
            iface.set_description(desc);
        }
        iface.mtu = im.u32_val("mtu").filter(|&m| m > 0);

        if let Some(vid) = im
            .obj("sub_interface")
            .and_then(|s| s.u16_val("vlan_id"))
            .filter(|&v| v > 0)
        {
            iface.l2_mut().access_vlan = Some(vid);
        }

        if let Some(v4) = im.obj("ipv4_config") {
            lower_iface_ipv4(
                iface_name,
                &vrf_name,
                v4,
                &mut iface,
                model,
                mgmt,
                &mut dns_seen,
                first_ipv4,
            );
        }

        if let Some(sec_arr) = im.arr("secondary_ip_configs") {
            for pfx in sec_arr
                .iter()
                .filter_map(Value::as_object)
                .filter_map(|m| m.parsed::<Ipv4Prefix>("address"))
            {
                iface.l3_mut().ipv4_addresses.push(pfx);
            }
        }

        if let Some(pfx) = im
            .obj("ipv6_config")
            .and_then(|v6| v6.obj("static_config"))
            .and_then(|s| s.parsed::<Ipv6Prefix>("address"))
        {
            iface.l3_mut().ipv6_addresses.push(pfx);
        }

        if let Some(bound) = im.arr("bound_interfaces") {
            for member in bound.iter().filter_map(Value::as_str) {
                bundle_members.push((member.to_owned(), iface_name.clone()));
            }
        }

        if let Some(wan_ids) = im.arr("site_wan_interface_ids") {
            for wid in wan_ids.iter().filter_map(Value::as_str) {
                let color = site_ctx
                    .wan_labels
                    .get(wid)
                    .cloned()
                    .unwrap_or_else(|| wid.to_owned());
                tunnel_colors.insert(iface_name.clone(), color);
            }
        }

        if let Some(zone_id) = im.ns("nat_zone_id") {
            ensure_zone(model, zone_id)
                .interfaces
                .insert(iface_name.clone());
        }

        lower_iface_nat_pools(im, model);
        lower_iface_multicast(iface_name, im, model);
        collect_iface_residuals(iface_name, im, residual_tree);

        model.interfaces.insert(iface_name.clone(), iface);
    }

    for (member, bundle) in bundle_members {
        if let Some(iface) = model.interfaces.get_mut(&member) {
            iface.set_bundle_id(bundle);
        }
    }
}

fn lower_bypass_pair(name: &str, im: &Map<String, Value>, model: &mut NeutralConfig) {
    let Some(bp) = im.obj("bypass_pair") else {
        return;
    };
    model.switching_mut().transparent_bridges.push(
        TransparentBridgeChain::new(
            name,
            bp.s("lan").unwrap_or("lan"),
            bp.s("wan").unwrap_or("wan"),
        )
        .with_fail_open(bp.b("use_state_propagation").unwrap_or(false)),
    );
}

#[allow(clippy::too_many_arguments)]
fn lower_iface_ipv4(
    iface_name: &str,
    vrf_name: &str,
    v4: &Map<String, Value>,
    iface: &mut NeutralInterface,
    model: &mut NeutralConfig,
    mgmt: &mut ManagementConfig,
    dns_seen: &mut BTreeSet<String>,
    first_ipv4: &mut Option<IpAddr>,
) {
    if let Some(pfx) = v4
        .obj("static_config")
        .and_then(|s| s.parsed::<Ipv4Prefix>("address"))
    {
        if first_ipv4.is_none() {
            *first_ipv4 = Some(IpAddr::V4(pfx.addr()));
        }
        iface.l3_mut().ipv4_addresses.push(pfx);
    }

    if let Some(servers) = v4.obj("dns_v4_config").and_then(|d| d.arr("name_servers")) {
        for s in servers.iter().filter_map(Value::as_str) {
            if !s.is_empty() && dns_seen.insert(s.to_owned()) {
                mgmt.time_and_naming.dns_servers.push(DnsServerEntry {
                    address: s.to_owned(),
                    vrf: (vrf_name != DEFAULT_VRF).then(|| vrf_name.to_owned()),
                    source_iface: Some(iface_name.to_owned()),
                });
            }
        }
    }

    if let Some(routes) = v4.arr("routes") {
        for r in routes.iter().filter_map(Value::as_object) {
            let Some(prefix) = r.parsed::<IpPrefix>("destination") else {
                continue;
            };
            let nh = match r.parsed::<IpAddr>("via") {
                Some(address) => StaticRouteNextHop::InterfaceAndIp {
                    interface: iface_name.to_owned(),
                    address,
                },
                None => StaticRouteNextHop::Interface {
                    interface: iface_name.to_owned(),
                },
            };
            let mut sr = StaticRoute::new(prefix, nh);
            vrf_name.clone_into(&mut sr.vrf);
            model.routing_mut().static_routes.push(sr);
        }
    }
}

fn lower_iface_nat_pools(im: &Map<String, Value>, model: &mut NeutralConfig) {
    let Some(pools) = im.arr("nat_pools") else {
        return;
    };
    for pool in pools.iter().filter_map(Value::as_object) {
        if let Some(pool_id) = pool.s("nat_pool_id")
            && let Some(first) = pool
                .arr("ipv4_ranges")
                .and_then(|r| r.first())
                .and_then(Value::as_object)
            && let (Some(start_ip), Some(end_ip)) = (
                first.parsed::<Ipv4Addr>("start"),
                first.parsed::<Ipv4Addr>("end"),
            )
        {
            model
                .security_mut()
                .nat_pools
                .entry(pool_id.to_owned())
                .or_insert_with(|| NatPool {
                    name: pool_id.to_owned(),
                    start_ip,
                    end_ip,
                    prefix_len: 32,
                });
        }
    }
}

fn lower_iface_multicast(iface_name: &str, im: &Map<String, Value>, model: &mut NeutralConfig) {
    let Some(mc) = im.obj("multicast_config") else {
        return;
    };
    if !mc.b("multicast_enabled").unwrap_or(false) {
        return;
    }
    let mut entry = InterfaceMulticastConfig {
        pim_mode: Some(PimMode::Sparse),
        ..InterfaceMulticastConfig::default()
    };
    if let Some(dr) = mc.u32_val("dr_priority") {
        entry.dr_priority = dr;
    }
    model
        .multicast_mut()
        .interfaces
        .insert(iface_name.to_owned(), entry);
}

fn collect_iface_residuals(iface_name: &str, im: &Map<String, Value>, residual_tree: &mut Tree) {
    const CONSUMED: &[&str] = &[
        "admin_up",
        "bound_interfaces",
        "bypass_pair",
        "description",
        "ethernet_port",
        "ipv4_config",
        "ipv6_config",
        "lldp_enabled",
        "loopback_config",
        "mtu",
        "multicast_config",
        "nat_pools",
        "nat_zone_id",
        "parent",
        "poe_enabled",
        "power_usage_threshold",
        "scope",
        "secondary_ip_configs",
        "site_wan_interface_ids",
        "sub_interface",
        "type",
        "used_for",
        "vrf_context_id",
    ];
    for (k, v) in im {
        if CONSUMED.contains(&k.as_str()) || is_empty_or_default_iface_val(k, v) {
            continue;
        }
        push_residual_line(
            residual_tree,
            &format!("interface {iface_name}"),
            &format!("{k}: {}", format_compact(v)),
        );
    }
}

fn is_empty_or_default_iface_val(key: &str, v: &Value) -> bool {
    if is_empty_yaml_val(v) {
        return true;
    }
    match (key, v) {
        ("directed_broadcast" | "sgi_apply_static_tag", Value::Bool(false)) => true,
        ("nat_port" | "nat_port_v6", Value::Number(n)) if n.as_u64() == Some(0) => true,
        ("peer_bypasspair_wan_port_type", Value::String(s)) if s.eq_ignore_ascii_case("none") => {
            true
        }
        _ => false,
    }
}

fn lower_ion_routing(
    routing_map: &Map<String, Value>,
    model: &mut NeutralConfig,
    residual_tree: &mut Tree,
) {
    if let Some(static_map) = routing_map.v_obj("static") {
        lower_ion_static_routes(static_map, model);
    }
    if let Some(bgp_map) = routing_map.obj("bgp") {
        lower_ion_bgp(bgp_map, model, residual_tree);
    }
    if let Some(rm_map) = routing_map.v_obj("route_maps") {
        lower_ion_route_maps(rm_map, model);
    }

    for (k, v) in routing_map {
        if k == "bgp"
            || k.starts_with("static")
            || k.starts_with("route_maps")
            || is_empty_yaml_val(v)
        {
            continue;
        }
        push_residual_line(
            residual_tree,
            "routing",
            &format!("{k}: {}", format_compact(v)),
        );
    }
}

fn lower_ion_static_routes(static_map: &Map<String, Value>, model: &mut NeutralConfig) {
    for rm in static_map.values().filter_map(Value::as_object) {
        let Some(prefix) = rm.parsed::<IpPrefix>("destination_prefix") else {
            continue;
        };
        let vrf = resolve_vrf(rm, model);
        let Some(nexthops) = rm.arr("nexthops") else {
            continue;
        };
        for nhm in nexthops.iter().filter_map(Value::as_object) {
            let nh = match (
                nhm.ns("nexthop_interface_id"),
                nhm.parsed::<IpAddr>("nexthop_ip"),
            ) {
                (Some(i), Some(a)) => StaticRouteNextHop::InterfaceAndIp {
                    interface: i.to_owned(),
                    address: a,
                },
                (None, Some(a)) => StaticRouteNextHop::Ip { address: a },
                (Some(i), None) => StaticRouteNextHop::Interface {
                    interface: i.to_owned(),
                },
                (None, None) => continue,
            };
            let mut sr = StaticRoute::new(prefix, nh);
            sr.vrf.clone_from(&vrf);
            sr.admin_distance = nhm
                .u32_val("admin_distance")
                .and_then(|v| u8::try_from(v).ok());
            model.routing_mut().static_routes.push(sr);
        }
    }
}

fn lower_ion_bgp(
    bgp_map: &Map<String, Value>,
    model: &mut NeutralConfig,
    residual_tree: &mut Tree,
) {
    let global = bgp_map.v_obj("global_config");
    let peers = bgp_map.v_obj("peers");
    let local_as = global.and_then(|g| g.u32_val("local_as_num")).unwrap_or(0);
    if local_as == 0 && peers.is_none_or(Map::is_empty) {
        return;
    }

    let mut proc = BgpProcess::new(local_as);
    if let Some(g) = global {
        proc.router_id = g.parsed("router_id");
        proc.maximum_paths = g.u32_val("maximum_paths");
        if let Some(adv) = g.get("prefixes_to_adv_to_wan")
            && !is_empty_yaml_val(adv)
        {
            push_residual_line(
                residual_tree,
                "routing bgp",
                &format!("prefixes_to_adv_to_wan: {}", format_compact(adv)),
            );
        }
    }

    if let Some(peers_map) = peers {
        for (peer_name, peer_val) in peers_map {
            let Some(pm) = peer_val.as_object() else {
                continue;
            };
            let Some(peer_ip) = pm
                .parsed::<IpAddr>("peer_ip")
                .or_else(|| pm.parsed("peer_ip_v6"))
            else {
                continue;
            };
            let mut nbr = BgpNeighbor::new(peer_ip);
            nbr.remote_as = pm.u32_val("remote_as_num").filter(|&a| a > 0);
            nbr.description = Some(
                pm.ns("description")
                    .unwrap_or(peer_name.as_str())
                    .to_owned(),
            );
            nbr.enabled = pm.b("shutdown").map(|shut| !shut);
            nbr.import_policy = pm.ns("route_map_in_id").map(ToOwned::to_owned);
            nbr.export_policy = pm.ns("route_map_out_id").map(ToOwned::to_owned);
            nbr.update_source = pm.ns("update_source").map(ToOwned::to_owned);
            nbr.default_originate = pm.b("advertise_default_route").unwrap_or(false);
            if let Some(vrf) = pm
                .ns("vrf_context_id")
                .filter(|v| !v.eq_ignore_ascii_case("default"))
            {
                ensure_vrf(model, vrf);
                vrf.clone_into(&mut proc.vrf);
            }
            proc.neighbors.insert(peer_ip, nbr);
        }
    }

    model.routing_mut().bgp_processes.push(proc);
}

#[allow(clippy::cognitive_complexity)]
fn lower_ion_route_maps(rm_map: &Map<String, Value>, model: &mut NeutralConfig) {
    for (rm_name, rm_val) in rm_map {
        let Some(rm) = rm_val.as_object() else {
            continue;
        };
        let mut policy = RoutePolicy {
            name: rm_name.clone(),
            statements: Vec::new(),
        };
        if let Some(entries) = rm.arr("route_map_entries") {
            for em in entries.iter().filter_map(Value::as_object) {
                let action = if em.b("permit").unwrap_or(true) {
                    RoutePolicyAction::Permit
                } else {
                    RoutePolicyAction::Deny
                };
                let mut stmt = RoutePolicyStatement::new(action);
                stmt.sequence = em.u32_val("order");
                stmt.continue_seq = em.u32_val("continue_entry");
                if let Some(m) = em.obj("match") {
                    if let Some(pl) = m.ns("ip_prefix_list_id") {
                        stmt.match_prefix_lists.push(pl.to_owned());
                    }
                    if let Some(cl) = m.ns("community_list_id") {
                        stmt.match_communities.push(cl.to_owned());
                    }
                    if let Some(ap) = m.ns("as_path_id") {
                        stmt.match_as_path_lists.push(ap.to_owned());
                    }
                }
                if let Some(s) = em.obj("set") {
                    stmt.set_local_preference = s.u32_val("local_preference");
                    stmt.set_metric = s.u32_val("metric");
                    stmt.set_tag = s.u32_val("tag");
                    stmt.set_next_hop = s.parsed("ip_next_hop");
                    if let Some(prepend) = s.s("as_path_prepend") {
                        stmt.set_as_path_prepend.extend(
                            prepend
                                .split_whitespace()
                                .filter_map(|t| t.parse::<u32>().ok()),
                        );
                    }
                    if let Some(comm) = s.ns("community") {
                        let dst = if s.b("additive_community").unwrap_or(false) {
                            &mut stmt.add_communities
                        } else {
                            &mut stmt.set_communities
                        };
                        dst.extend(comm.split_whitespace().map(ToOwned::to_owned));
                    }
                }
                policy.statements.push(stmt);
            }
        }
        model
            .policy_mut()
            .route_policies
            .insert(rm_name.clone(), policy);
    }
}

fn lower_ion_ospf(
    elem_map: &Map<String, Value>,
    model: &mut NeutralConfig,
    residual_tree: &mut Tree,
) {
    let Some(arr) = elem_map.v_arr("ospfglobalconfigs") else {
        return;
    };
    for om in arr.iter().filter_map(Value::as_object) {
        if let Some(rid) = om.parsed::<Ipv4Addr>("router_id") {
            let mut proc = OspfProcess::new("default");
            proc.router_id = Some(rid);
            model.routing_mut().ospf_processes.push(proc);
        } else if let Some(adv) = om.ns("prefix_adv_type_to_lan") {
            push_residual_line(
                residual_tree,
                "ospfglobalconfigs",
                &format!("prefix_adv_type_to_lan: {adv}"),
            );
        }
    }
}

fn lower_ion_multicast(elem_map: &Map<String, Value>, model: &mut NeutralConfig) {
    if let Some(arr) = elem_map.v_arr("multicastglobalconfigs")
        && arr
            .iter()
            .filter_map(Value::as_object)
            .any(|mm| mm.b("bsm_enabled").unwrap_or(false))
    {
        let _ = model.multicast_mut();
    }
}

fn lower_ion_management(
    elem_map: &Map<String, Value>,
    mgmt: &mut ManagementConfig,
    residual_tree: &mut Tree,
) {
    lower_ion_ntp(elem_map, mgmt);
    lower_ion_syslog(elem_map, mgmt);
    lower_ion_snmp(elem_map, mgmt);
    lower_ion_tacacs(elem_map, mgmt);
    lower_ion_toolkit(elem_map, mgmt, residual_tree);
    lower_ion_ipfix(elem_map, mgmt);
}

fn lower_ion_ntp(elem_map: &Map<String, Value>, mgmt: &mut ManagementConfig) {
    let Some(arr) = elem_map.v_arr("ntp") else {
        return;
    };
    for nm in arr.iter().filter_map(Value::as_object) {
        let src_iface = nm
            .arr("source_interface_ids")
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        if let Some(servers) = nm.arr("ntp_servers") {
            for host in servers
                .iter()
                .filter_map(Value::as_object)
                .filter_map(|s| s.ns("host"))
            {
                mgmt.time_and_naming.ntp_servers.push(NtpServerEntry {
                    address: host.to_owned(),
                    vrf: None,
                    source_iface: src_iface.clone(),
                    prefer: false,
                    key_id: None,
                });
            }
        }
    }
}

fn lower_ion_syslog(elem_map: &Map<String, Value>, mgmt: &mut ManagementConfig) {
    let Some((_, sys_val)) = find_versioned_key(elem_map, "syslog") else {
        return;
    };
    let entries: Vec<&Map<String, Value>> = match sys_val {
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
        Value::Object(obj) => obj.values().filter_map(Value::as_object).collect(),
        _ => Vec::new(),
    };
    for sm in entries {
        if !sm.b("enabled").unwrap_or(true) {
            continue;
        }
        let host = ["server_ip", "server_fqdn", "syslog_profile_id", "name"]
            .iter()
            .find_map(|k| sm.ns(k));
        if let Some(h) = host {
            mgmt.observability.syslog_hosts.push(SyslogTarget {
                host: h.to_owned(),
                vrf: None,
                transport: sm.s("protocol").map(str::to_lowercase),
                port: sm.u16_val("server_port"),
                facility: None,
                min_severity: sm.s("severity_level").map(ToOwned::to_owned),
                source_iface: sm.s("source_interface").map(ToOwned::to_owned),
            });
        }
    }
}

fn lower_ion_snmp(elem_map: &Map<String, Value>, mgmt: &mut ManagementConfig) {
    let Some(arr) = elem_map.obj("snmp").and_then(|s| s.v_arr("agent")) else {
        return;
    };
    for am in arr.iter().filter_map(Value::as_object) {
        if let Some(contact) = am.ns("system_contact") {
            mgmt.observability.snmp.contact = Some(contact.to_owned());
        }
        if let Some(loc) = am.ns("system_location") {
            mgmt.observability.snmp.location = Some(loc.to_owned());
        }
        if let Some(v3) = am.obj("v3_config") {
            if v3.b("enabled").unwrap_or(false) {
                mgmt.observability.snmp.v3_enabled = true;
            }
            if let Some(users) = v3.arr("users_access") {
                for um in users.iter().filter_map(Value::as_object) {
                    let Some(user_name) = um.s("user_name") else {
                        continue;
                    };
                    mgmt.observability.snmp.v3_users.push(SnmpV3User {
                        username: user_name.to_owned(),
                        group: um.s("user_type").unwrap_or("ro").to_owned(),
                        auth_protocol: um.s("auth_type").map(ToOwned::to_owned),
                        auth_secret: um.ns("auth_phrase").map(SecretValue::from),
                        priv_protocol: um.s("enc_type").map(ToOwned::to_owned),
                        priv_secret: um.ns("enc_phrase").map(SecretValue::from),
                        acl: None,
                        localized_key: false,
                    });
                }
            }
        }
    }
}

fn lower_ion_tacacs(elem_map: &Map<String, Value>, mgmt: &mut ManagementConfig) {
    let Some(tac_map) = elem_map.v_obj("tacacs_plus_servers") else {
        return;
    };
    for (group_name, g_val) in tac_map {
        let Some(gm) = g_val.as_object() else {
            continue;
        };
        if !gm.b("enabled").unwrap_or(true) {
            continue;
        }
        let mut group = AaaServerGroup {
            name: group_name.clone(),
            protocol: AaaGroupProtocol::TacacsPlus,
            vrf: None,
            source_iface: gm.s("source_interface_id").map(ToOwned::to_owned),
            servers: Vec::new(),
        };
        if let Some(servers) = gm.arr("tacacs_plus_servers") {
            for sm in servers.iter().filter_map(Value::as_object) {
                if let Some(host) = sm.ns("server_ip").or_else(|| sm.ns("server_fqdn")) {
                    group.servers.push(AaaGroupMember {
                        host: host.to_owned(),
                        port: sm.u16_val("server_port"),
                        key: sm.ns("secret").map(SecretValue::from),
                        timeout_secs: sm.u32_val("timeout"),
                        ..AaaGroupMember::default()
                    });
                }
            }
        } else if let Some(profile) = gm.ns("tacacs_plus_profile_id") {
            group.servers.push(AaaGroupMember {
                host: format!("profile:{profile}"),
                ..AaaGroupMember::default()
            });
        }
        mgmt.aaa.server_groups.insert(group_name.clone(), group);
    }
}

fn lower_ion_toolkit(
    elem_map: &Map<String, Value>,
    mgmt: &mut ManagementConfig,
    residual_tree: &mut Tree,
) {
    let Some(tm) = elem_map.v_obj("toolkit") else {
        return;
    };
    if let Some(ssh_enabled) = tm.b("ssh_enabled") {
        mgmt.access.ssh = Some(SshServiceConfig {
            enabled: ssh_enabled,
            version: Some(2),
            ..SshServiceConfig::default()
        });
    }
    for key in [
        "account_disable_interval",
        "inactive_interval",
        "retry_login_count",
        "ssh_outbound_enabled",
    ] {
        if let Some(val) = tm.get(key)
            && !is_empty_yaml_val(val)
        {
            push_residual_line(
                residual_tree,
                "toolkit",
                &format!("{key}: {}", format_compact(val)),
            );
        }
    }
}

fn lower_ion_ipfix(elem_map: &Map<String, Value>, mgmt: &mut ManagementConfig) {
    let Some(im) = elem_map.v_obj("ipfix") else {
        return;
    };
    mgmt.observability.flow_exporters.push(FlowExporterConfig {
        name: im.s("name").unwrap_or("ipfix").to_owned(),
        protocol: FlowExportProtocol::Ipfix,
        destination: im
            .s("ipfixprofile_id")
            .unwrap_or("ipfix-profile")
            .to_owned(),
        port: None,
        vrf: None,
        source_iface: None,
        sampling_rate: None,
    });
}

fn lower_ion_element_residuals(elem_map: &Map<String, Value>, residual_tree: &mut Tree) {
    const CONSUMED_PREFIXES: &[&str] = &[
        "interfaces",
        "routing",
        "ntp",
        "syslog",
        "snmp",
        "tacacs_plus_servers",
        "toolkit",
        "ipfix",
        "ospfglobalconfigs",
        "multicastglobalconfigs",
    ];
    const IGNORED_METADATA: &[&str] = &[
        "admin_action",
        "admin_renew_state",
        "admin_suspend_state",
        "allowed_roles",
        "cellular_modules_sim_security v2.0",
        "cluster_id",
        "connected",
        "deployment_op",
        "description",
        "device_change_mode_start_time",
        "device_change_mode_state",
        "device_mode",
        "fips_mode",
        "fips_mode_change_start_time",
        "l3_direct_private_wan_forwarding",
        "l3_lan_forwarding",
        "led_config",
        "main_power_usage_threshold",
        "model_name",
        "override_indicator",
        "role",
        "serial_number",
        "software_version",
        "state",
        "tags",
        "vpn_to_vpn_forwarding",
    ];

    for (k, v) in elem_map {
        if CONSUMED_PREFIXES.iter().any(|p| k.starts_with(p))
            || IGNORED_METADATA.contains(&k.as_str())
            || is_empty_yaml_val(v)
        {
            continue;
        }
        push_residual_line(
            residual_tree,
            "element",
            &format!("{k}: {}", format_compact(v)),
        );
    }
}

fn push_residual_line(tree: &mut Tree, section: &str, line: &str) {
    let root = tree.root;
    if let Ok(parent_id) = tree.add_child(root, section, true, true) {
        let _ = tree.add_child(parent_id, line, true, true);
    }
}

fn value_as_u32(v: &Value) -> Option<u32> {
    if let Some(u) = v.as_u64() {
        return u32::try_from(u).ok();
    }
    v.as_str().and_then(|s| s.trim().parse::<u32>().ok())
}

fn is_empty_yaml_val(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

fn format_compact(v: &Value) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(a) => format!("[{} item(s)]", a.len()),
        Value::Object(m) => {
            let keys: Vec<&str> = m.keys().take(4).map(String::as_str).collect();
            if m.len() > 4 {
                format!("{{{}, ... ({} keys)}}", keys.join(", "), m.len())
            } else {
                format!("{{{}}}", keys.join(", "))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNTHETIC_ION_SITE_YAML: &str = r"sites v4.13:
  00042 - SYNTH-BRANCH:
    admin_state: active
    element_cluster_role: SPOKE
    network_policysetstack_id: Branch-Net-Stack
    bind_hubclusters v4.0:
      - SYNTH-HUB: HUB-CLUSTER-1
    waninterfaces v2.10:
      WAN-ISP1:
        bfd_mode: aggressive
        label_id: public-internet
        link_bw_down: 500.0
        link_bw_up: 500.0
    elements v3.1:
      synth-branch-ion-1:
        l3_lan_forwarding: true
        interfaces v4.21:
          '1':
            admin_up: true
            description: Primary Internet Circuit
            ipv4_config:
              dns_v4_config:
                name_servers:
                  - 192.0.2.53
              routes:
                - destination: 0.0.0.0/0
                  via: 198.51.100.1
              static_config:
                address: 198.51.100.2/30
              type: static
            mtu: 1500
            nat_zone_id: internet
            site_wan_interface_ids:
              - WAN-ISP1
            type: port
          '2':
            admin_up: true
            description: Branch LAN Trunk
            ipv4_config:
              static_config:
                address: 203.0.113.1/24
              type: static
            mtu: 1500
            type: port
        routing:
          bgp:
            global_config v2.5:
              graceful_restart: true
              local_as_num: '64512'
              maximum_paths: 4
              router_id: 203.0.113.1
            peers v3.0:
              CORE-SW-1:
                advertise_default_route: true
                description: Branch Core Switch
                peer_ip: 203.0.113.2
                remote_as_num: '64513'
                route_map_in_id: CORE_IN
                route_map_out_id: CORE_OUT
                shutdown: false
          route_maps v2.3:
            CORE_IN:
              route_map_entries:
                - order: 10
                  permit: true
                  match:
                    ip_prefix_list_id: LAN_PREFIXES
                  set:
                    local_preference: 200
            CORE_OUT:
              route_map_entries:
                - order: 10
                  permit: true
                  set:
                    as_path_prepend: '64512 64512'
                    community: '64512:100'
                    additive_community: true
          static v2.3:
            CORP_LAN:
              destination_prefix: 192.0.2.0/24
              nexthops:
                - admin_distance: 10
                  nexthop_ip: 203.0.113.2
              vrf_context_id: default
        ntp v2.0:
          - name: corp-ntp
            ntp_servers:
              - host: 192.0.2.123
        syslog v2.3:
          - enabled: true
            name: corp-syslog
            protocol: udp
            server_ip: 192.0.2.151
            server_port: 514
            severity_level: informational
        snmp:
          agent v2.1:
            - v3_config:
                enabled: true
                users_access:
                  - user_name: netops
                    user_type: ro
                    auth_type: sha
                    auth_phrase: synthetic-auth-secret
                    enc_type: aes
                    enc_phrase: synthetic-priv-secret
        tacacs_plus_servers v2.0:
          CORP_TACACS:
            enabled: true
            source_interface_id: '2'
            tacacs_plus_profile_id: Corp-Tacacs-Profile
        toolkit v2.2:
          ssh_enabled: true
          retry_login_count: 5
        spoke_ha_config:
          cluster_id: BRANCH-HA-1
          enable: true
          priority: 100
";

    fn assert_ion_management_posture(m: &NeutralConfig) {
        let mgmt = m.management.as_ref().expect("management");
        assert_eq!(mgmt.time_and_naming.ntp_servers.len(), 1);
        assert_eq!(mgmt.time_and_naming.dns_servers.len(), 1);
        assert_eq!(mgmt.observability.syslog_hosts.len(), 1);
        assert!(mgmt.observability.snmp.v3_enabled);
        assert_eq!(mgmt.observability.snmp.v3_users.len(), 1);
        assert!(mgmt.aaa.server_groups.contains_key("CORP_TACACS"));
        assert!(mgmt.access.ssh.as_ref().is_some_and(|s| s.enabled));
    }

    fn assert_ion_sdwan_overlay(m: &NeutralConfig) {
        let sdwan = m
            .overlays
            .as_ref()
            .and_then(|o| o.sdwan_overlay.as_ref())
            .expect("sdwan overlay");
        assert_eq!(sdwan.site_id, 42);
        assert_eq!(
            sdwan.tunnel_colors.get("1").map(String::as_str),
            Some("public-internet")
        );
        assert!(matches!(
            sdwan.topology_mode,
            SdWanTopologyMode::HubAndSpoke { .. }
        ));
    }

    #[test]
    fn parses_synthetic_ion_site_into_neutral_config_and_residuals() {
        let site = parse_palo_alto_ion_site(SYNTHETIC_ION_SITE_YAML).expect("parse ION YAML");
        assert_eq!(site.site_name, "00042 - SYNTH-BRANCH");
        assert_eq!(site.devices.len(), 1);

        let dev = site
            .devices
            .get("synth-branch-ion-1")
            .expect("element present");
        let m = &dev.neutral;
        assert_eq!(m.system.hostname.as_deref(), Some("synth-branch-ion-1"));
        assert_eq!(m.interfaces.len(), 2);
        assert_eq!(m.interfaces["1"].ipv4_addresses().len(), 1);
        assert_eq!(m.routing.static_routes.len(), 2);
        assert_eq!(m.routing.bgp_processes.len(), 1);
        assert_eq!(m.routing.bgp_processes[0].local_as, 64512);
        assert_eq!(m.routing.bgp_processes[0].neighbors.len(), 1);
        assert_eq!(m.policy.route_policies.len(), 2);

        assert_ion_sdwan_overlay(m);
        assert_ion_management_posture(m);
        assert!(!dev.residual.is_empty());
        assert_ne!(site.site_residuals.len(), 0);
    }
}
